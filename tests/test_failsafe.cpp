// The fail-safe timeout: what an offline client changed is restored, and only where nobody else has
// changed it since (gateway-protocol.md §15). Each client has its own entries, fail-safe timeout and
// reports. Case for case as the Python gateway's tests, and an ARM confirmed only once kept.

#include "test.h"
#include "../components/nibegw/TgwControl.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <optional>
#include <set>
#include <sstream>

using namespace esphome::nibegw;
using tgw::ArmRefusal;
using tgw::ArmResult;
using tgw::TriggeredOutcome;
using tgw::MessageType;
using tgw::Tag;

namespace {

const tgw::Peer A{0x0A0200C0, 40000};  // 192.0.2.10
const tgw::Peer B{0x0A0200C0, 40001};
const tgw::Peer C{0x0B0200C0, 40000};  // 192.0.2.11
const std::vector<uint8_t> THERMAESTRO(16, 0xA1);
const std::vector<uint8_t> RIG(16, 0xB2);

tgw::ClientId id(const std::vector<uint8_t> &client) {
  return tgw::ClientId(client.begin(), client.end());
}
const request_key_type READ_KEY{0x20, 0x69};
const request_key_type WRITE_KEY{0x20, 0x6B};
constexpr uint32_t BOOT = 0xDEADBEEF;
constexpr uint64_t S = 1000000;
constexpr uint16_t OFFSET = 47011;
constexpr uint32_t SET = 0xFFFE, FOUND = 0xFFFC;  // Thermaestro's -2, the household's -4

std::vector<uint8_t> psk() {
  std::vector<uint8_t> key(32);
  for (int i = 0; i < 32; i++)
    key[i] = i;
  return key;
}

std::vector<uint8_t> nonce() {
  std::vector<uint8_t> n(16);
  for (int i = 0; i < 16; i++)
    n[i] = 0x10 + i;
  return n;
}

// What the gateway keeps through a reboot: shared by the gateways a test restarts.
struct Store {
  std::optional<tgw::FailsafeSaved> saved;
  bool unreadable{false};  // for now
};

// A gateway: its queues, engine and control port, started at 0.
struct Gateway {
  request_queues_type queues;
  tgw::BusStats bus;
  tgw::Engine engine{queues, {READ_KEY, WRITE_KEY}, 3};
  std::unique_ptr<tgw::Control> control;
  uint8_t drawn{0};  // added to what is drawn at random: another value, another draw

  explicit Gateway(std::shared_ptr<Store> store = nullptr, bool with_psk = true, uint64_t started_us = 0) {
    tgw::ControlSettings s;
    s.started_us = started_us;
    s.boot_id = BOOT;
    s.plain_read_port = 9999;
    s.acknowledged = {0x20};
    s.impl_version = "test";
    s.random = [this](uint8_t *out, size_t len) {
      for (size_t i = 0; i < len; i++)
        out[i] = 0x20 + i + drawn;
    };
    if (with_psk) {
      s.has_psk = true;
      std::memcpy(s.psk, psk().data(), 32);
    }
    if (store) {
      s.failsafe.load = [store](tgw::FailsafeSaved &saved) {
        if (store->unreadable)
          return tgw::Loaded::UNREADABLE;
        if (!store->saved)
          return tgw::Loaded::NOTHING;
        saved = *store->saved;
        return tgw::Loaded::FOUND;
      };
      s.failsafe.save = [store](const tgw::FailsafeSaved &saved) { store->saved = saved; };
    }
    control = std::make_unique<tgw::Control>(engine, bus, s);
  }

  const tgw::Failsafe &failsafe() const {
    return *control->failsafe();
  }
};

// The ARMs waiting for their entries to be kept, answered once the platform has written
// them (or, `ok` false, couldn't).
std::vector<tgw::Message> written(Gateway &g, const tgw::Peer &to, uint64_t now_us, bool ok = true);

std::vector<tgw::Message> decoded_to(const std::vector<tgw::Datagram> &out, const tgw::Peer &to) {
  std::vector<tgw::Message> found;
  for (const auto &d : out) {
    if (d.to == to)
      found.push_back(tgw::decode(d.data.data(), d.data.size()).msg);
  }
  return found;
}

std::vector<tgw::Message> written(Gateway &g, const tgw::Peer &to, uint64_t now_us, bool ok) {
  return decoded_to(g.control->saved(ok, now_us), to);
}

// The pump takes the write that waits, and answers it.
void taken(Gateway &g, uint64_t now_us);
std::vector<uint8_t> write_request(uint16_t reg, uint32_t value);

// An authenticated session, with its signing state.
struct Client {
  Gateway &gateway;
  tgw::Control &control;
  tgw::Peer addr;
  std::vector<uint8_t> key = std::vector<uint8_t>(32);
  uint32_t seq{1};
  tgw::Message welcome;
  std::vector<tgw::Message> after_welcome;

  // `kept`: whether what its WELCOME waits for, if it does, can be.
  Client(Gateway &g, const tgw::Peer &a, uint64_t now_us, std::vector<tgw::Option> options = {},
         const std::vector<uint8_t> &client = THERMAESTRO, bool kept = true)
      : gateway(g), control(*g.control), addr(a) {
    tgw::Message hello;
    hello.type = MessageType::HELLO;
    hello.id = 1;
    hello.options.push_back({static_cast<uint16_t>(static_cast<uint16_t>(Tag::CLIENT_NONCE) | tgw::CRITICAL), nonce()});
    for (auto &o : options)
      hello.options.push_back(o);
    if (!client.empty())
      hello.options.push_back({static_cast<uint16_t>(Tag::CLIENT_ID), client});
    auto data = tgw::encode(hello, psk().data(), 1);
    auto replies = decoded_to(control.handle(data.data(), data.size(), addr, now_us), addr);
    if (replies.empty())
      replies = written(g, addr, now_us, kept);
    CHECK(!replies.empty() && replies[0].type == MessageType::WELCOME);
    if (replies.empty())
      return;
    welcome = replies[0];
    after_welcome.assign(replies.begin() + 1, replies.end());
    const tgw::Option *gateway_nonce = tgw::find_option(welcome.options, Tag::GATEWAY_NONCE);
    CHECK(gateway_nonce != nullptr);
    if (gateway_nonce != nullptr)
      tgw::session_key(psk().data(), nonce().data(), gateway_nonce->value.data(), BOOT, key.data());
  }

  std::vector<tgw::Message> send(const tgw::Message &msg, uint64_t now_us) {
    auto data = tgw::encode(msg, key.data(), ++seq);
    return decoded_to(control.handle(data.data(), data.size(), addr, now_us), addr);
  }

  void writes(uint16_t reg, uint32_t value, uint64_t now_us) {
    tgw::Message m;
    m.type = MessageType::REQUEST;
    m.id = 9000;
    m.address = 0x20;
    m.token = 0x6B;
    m.frame = write_request(reg, value);
    send(m, now_us);
  }

  // An entry is armed, and then its value written.
  std::vector<tgw::Message> changes(const tgw::Message &msg, uint64_t now_us) {
    auto answers = send(msg, now_us);
    if (answers.empty() || answers[0].result == static_cast<uint8_t>(ArmResult::ARMED)) {
      writes(msg.reg, msg.expected, now_us);
      taken(gateway, now_us);
    }
    return answers;
  }
};

tgw::Option asking(uint16_t seconds = 900, uint8_t entries = 16) {
  tgw::Option o = tgw::Option::u16(Tag::FAILSAFE, seconds);
  o.value.push_back(entries);
  o.value.push_back(0);
  o.value.push_back(0);
  return o;
}

// For a session that goes on through minutes without a message.
tgw::Option lasting() {
  return tgw::Option::u16(Tag::LEASE_S, 600);
}

std::vector<uint8_t> write_request(uint16_t reg, uint32_t value) {
  std::vector<uint8_t> frame{0xC0, 0x6B, 0x06, uint8_t(reg), uint8_t(reg >> 8)};
  for (int i = 0; i < 4; i++)
    frame.push_back(value >> (8 * i));
  frame.push_back(tgw::bus_checksum(frame.data(), frame.size()));
  return frame;
}

std::vector<uint8_t> read_request(uint16_t reg) {
  std::vector<uint8_t> frame{0xC0, 0x69, 0x02, uint8_t(reg), uint8_t(reg >> 8)};
  frame.push_back(tgw::bus_checksum(frame.data(), frame.size()));
  return frame;
}

tgw::Message arm(uint8_t entry = 0, uint16_t reg = OFFSET, uint32_t expected = SET, uint32_t put = FOUND) {
  tgw::Message m;
  m.type = MessageType::ARM;
  m.id = 10 + entry;
  m.entry = entry;
  m.width = 2;
  m.reg = reg;
  m.expected = expected;
  m.frame = write_request(reg, put);
  return m;
}

tgw::Message simple(MessageType type, uint8_t entry = 0, uint32_t id = 0) {
  tgw::Message m;
  m.type = type;
  m.id = id;
  m.entry = entry;
  return m;
}

uint32_t opt(const tgw::Message &m, Tag tag) {
  const tgw::Option *o = tgw::find_option(m.options, tag);
  return o == nullptr ? 0xFFFFFFFF : o->as_uint();
}

std::vector<uint8_t> failsafe_option(const tgw::Message &welcome) {
  const tgw::Option *o = tgw::find_option(welcome.options, Tag::FAILSAFE);
  return o == nullptr ? std::vector<uint8_t>{} : o->value;
}

// A telegram from the pump to MODBUS40, a 0x5C in its data sent doubled.
std::vector<uint8_t> telegram(uint8_t command, const std::vector<uint8_t> &payload) {
  std::vector<uint8_t> data;
  for (auto b : payload) {
    data.push_back(b);
    if (b == 0x5C)
      data.push_back(b);
  }
  std::vector<uint8_t> t{0x5C, 0x00, 0x20, command, uint8_t(data.size())};
  t.insert(t.end(), data.begin(), data.end());
  t.push_back(tgw::bus_checksum(t.data() + 1, t.size() - 1));
  return t;
}

// The pump's side of the bus: tokens, and the answers to what it took.
struct Pump {
  Gateway &g;
  std::map<uint16_t, uint32_t> registers;
  std::vector<std::pair<uint16_t, uint32_t>> writes;
  std::vector<tgw::Datagram> sent;  // what the gateway sent the clients meanwhile
  bool refuses{false};              // it says no to a write, and doesn't do it
  bool silent{false};               // it takes a request, and doesn't answer it
  std::optional<uint16_t> deaf;     // nor ever one for this register

  Pump(Gateway &gateway, std::map<uint16_t, uint32_t> values) : g(gateway), registers(std::move(values)) {}

  void exchange(std::vector<uint8_t> data, tgw::Exchange::Reply reply, size_t reply_len, uint64_t now_us,
                uint64_t reply_us) {
    data.push_back(0x06);
    auto x = tgw::make_exchange(data.data(), data.size(), true, reply, reply_len, now_us, reply_us);
    auto out = g.control->on_exchange(x);
    sent.insert(sent.end(), out.begin(), out.end());
  }

  void cycle(uint64_t now_us, std::vector<uint8_t> tokens = {0x69, 0x6B}) {
    for (uint8_t token : tokens) {
      const QueuedRequest *queued = g.engine.reply_for(0x20, token, now_us);
      std::optional<std::vector<uint8_t>> reply;
      if (queued != nullptr)
        reply = queued->data;
      auto data = telegram(token, {});
      if (reply)
        data.insert(data.end(), reply->begin(), reply->end());
      exchange(data, reply ? tgw::Exchange::Reply::QUEUED : tgw::Exchange::Reply::NONE, reply ? reply->size() : 0,
               now_us, reply ? now_us : 0);
      if (!reply || silent)
        continue;
      uint16_t reg = (*reply)[3] | ((*reply)[4] << 8);
      if (deaf == reg)
        continue;
      std::vector<uint8_t> answer;
      if (token == 0x69) {
        uint32_t value = registers.count(reg) ? registers[reg] : 0;
        answer = telegram(0x6A, {uint8_t(reg), uint8_t(reg >> 8), uint8_t(value), uint8_t(value >> 8),
                                 uint8_t(value >> 16), uint8_t(value >> 24)});
      } else {
        uint32_t value = ((*reply)[5] | ((*reply)[6] << 8)) & 0xFFFF;
        if (!refuses) {
          registers[reg] = value;
          writes.emplace_back(reg, value);
        }
        answer = telegram(0x6C, {uint8_t(refuses ? 0 : 1)});
      }
      exchange(answer, tgw::Exchange::Reply::NONE, 0, now_us + 1000, 0);
    }
  }

  void run(uint64_t start_us, uint64_t until_us, uint64_t step_us = S) {
    for (uint64_t t = start_us; t <= until_us; t += step_us) {
      auto out = g.control->tick(t);
      sent.insert(sent.end(), out.begin(), out.end());
      cycle(t);
    }
  }
};

void taken(Gateway &g, uint64_t now_us) {
  Pump(g, {}).cycle(now_us, {0x6B});
}

using Writes = std::vector<std::pair<uint16_t, uint32_t>>;

bool is_answer(const std::vector<tgw::Message> &replies, ArmResult result, ArmRefusal detail = ArmRefusal::NONE) {
  return replies.size() == 1 && replies[0].type == MessageType::ARMED &&
         replies[0].result == static_cast<uint8_t>(result) && replies[0].detail == static_cast<uint16_t>(detail);
}

bool is_triggered(const tgw::Message &m, uint8_t entry, TriggeredOutcome outcome) {
  return m.type == MessageType::TRIGGERED && m.entry == entry && m.outcome == static_cast<uint8_t>(outcome);
}

std::set<uint8_t> armed_numbers(const Gateway &g, const std::vector<uint8_t> &client = THERMAESTRO) {
  std::set<uint8_t> numbers;
  auto found = g.failsafe().clients().find(id(client));
  if (found != g.failsafe().clients().end()) {
    for (const auto &[number, entry] : found->second.armed)
      numbers.insert(number);
  }
  return numbers;
}

// Armed (and kept) at 299 s and offline for 300 s, so triggered at 599 s; the gateway gone
// without a word while its read (or, with `past_read`, its write) is still out.
std::shared_ptr<Store> firing_saved(bool past_read) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client(g, A, 0, {asking(300), lasting()}).changes(arm(), 299 * S);
  written(g, A, 299 * S);
  Pump pump{g, {{OFFSET, SET}}};
  g.control->tick(599 * S);  // the read is queued
  if (past_read)
    pump.cycle(599 * S + 500000, {0x69});  // answered: the write is queued
  g.control->tick(tgw::Failsafe::SAVE_EVERY_US);
  CHECK(pump.writes.empty());
  return store;
}

}  // namespace

TEST(failsafe_granted_only_with_a_key_and_when_asked) {
  Gateway g;
  Client granted(g, A, 0, {asking(60, 40)});
  CHECK(test::hex(failsafe_option(granted.welcome)) == test::hex({0x2C, 0x01, 16, 0, 0}));  // 300 s, 16 entries
  CHECK(opt(granted.welcome, Tag::FEATURES) & tgw::feature::FAILSAFE);
  Client plain(g, B, 0);
  CHECK(failsafe_option(plain.welcome).empty());
  CHECK(is_answer(plain.changes(arm(), 1), ArmResult::REFUSED, ArmRefusal::NOT_GRANTED));

  Gateway keyless(nullptr, false);
  tgw::Message hello;
  hello.type = MessageType::HELLO;
  hello.id = 1;
  hello.options.push_back(asking());
  auto data = tgw::encode(hello);
  auto replies = decoded_to(keyless.control->handle(data.data(), data.size(), A, 0), A);
  CHECK(replies.size() == 1 && failsafe_option(replies[0]).empty());
  CHECK(!(opt(replies.at(0), Tag::FEATURES) & tgw::feature::FAILSAFE));
  CHECK(keyless.control->failsafe() == nullptr);
}

TEST(failsafe_what_arm_refuses) {
  Gateway g;
  Client client(g, A, 0, {asking(900, 4)});
  CHECK(is_answer(client.changes(arm(4), 1), ArmResult::REFUSED, ArmRefusal::NO_SUCH_ENTRY));
  tgw::Message m = arm();
  m.width = 3;
  CHECK(is_answer(client.send(m, 1), ArmResult::REFUSED, ArmRefusal::BAD_WIDTH));
  m = arm();
  m.frame = read_request(OFFSET);
  CHECK(is_answer(client.send(m, 1), ArmResult::REFUSED, ArmRefusal::INVALID_FRAME));
  m = arm();
  m.reg = 47012;
  CHECK(is_answer(client.send(m, 1), ArmResult::REFUSED, ArmRefusal::REGISTER_MISMATCH));
  auto armed = client.changes(arm(), 2);
  CHECK(is_answer(armed, ArmResult::ARMED));
  CHECK(armed.at(0).id == 10 && armed.at(0).gw_time_us == 2);
}

TEST(failsafe_an_offline_client_has_its_change_restored_and_hears_of_it) {
  Gateway g;
  Client client(g, A, 0, {asking()});
  client.changes(arm(), 1 * S);
  Pump pump{g, {{OFFSET, SET}}};
  pump.run(2 * S, 899 * S, 60 * S);
  CHECK(pump.writes.empty());  // still within its fail-safe timeout
  pump.run(902 * S, 910 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
  Client back(g, A, 1000 * S, {asking()});
  CHECK(test::hex(failsafe_option(back.welcome)) == test::hex({0x84, 0x03, 16, 0, 1}));
  CHECK(back.after_welcome.size() == 1);
  if (back.after_welcome.size() == 1) {
    const auto &triggered = back.after_welcome[0];
    CHECK(is_triggered(triggered, 0, TriggeredOutcome::RESTORED) && triggered.reg == OFFSET);
    CHECK(triggered.triggered_us > 900 * S && triggered.id == 0);
  }
  CHECK(is_answer(back.send(simple(MessageType::ACK_TRIGGERED, 0, 7), 1001 * S), ArmResult::DISARMED));
  Client again(g, A, 1002 * S, {asking()});
  CHECK(again.after_welcome.empty());
  pump.run(1003 * S, 3000 * S, 60 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));  // once only
}

TEST(failsafe_a_change_made_by_someone_else_is_never_written_over) {
  Gateway g;
  Client(g, A, 0, {asking()}).changes(arm(), 1 * S);
  Pump pump{g, {{OFFSET, 0x0001}}};  // set to +1 at the pump while Thermaestro was away
  pump.run(901 * S, 910 * S);
  CHECK(pump.writes.empty());
  CHECK(pump.registers[OFFSET] == 0x0001);
  Client back(g, A, 1000 * S, {asking()});
  CHECK(back.after_welcome.size() == 1);
  if (back.after_welcome.size() == 1) {
    CHECK(is_triggered(back.after_welcome[0], 0, TriggeredOutcome::SKIPPED));
    CHECK(back.after_welcome[0].read == 0x0001);
  }
}

TEST(failsafe_any_message_from_the_client_keeps_it_from_triggering_and_disarm_ends_it) {
  Gateway g;
  Client client(g, A, 0, {asking(), lasting()});
  client.changes(arm(), 1 * S);
  Pump pump{g, {{OFFSET, SET}}};
  for (uint64_t t = 500; t < 3000; t += 500) {
    client.send(simple(MessageType::KEEPALIVE), t * S);
    pump.run(t * S, t * S + 10 * S);
  }
  CHECK(pump.writes.empty());
  CHECK(is_answer(client.send(simple(MessageType::DISARM, 0), 3000 * S), ArmResult::DISARMED));
  pump.run(3001 * S, 6000 * S, 60 * S);
  CHECK(pump.writes.empty());
}

TEST(failsafe_a_client_back_meanwhile_stops_the_triggering_after_the_entry_under_way) {
  Gateway g;
  Client client(g, A, 0, {asking()});
  client.changes(arm(0), 1 * S);
  client.changes(arm(1, 47376, 0xFF6A, 0x0096), 1 * S);
  Pump pump{g, {{OFFSET, SET}, {47376, 0xFF6A}}};
  g.control->tick(901 * S);  // entry 0's read is queued
  Client back(g, A, 901 * S + 1, {asking()});
  pump.run(902 * S, 920 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
  CHECK(armed_numbers(g) == std::set<uint8_t>{1});
}

TEST(failsafe_an_entry_keeps_its_number_until_its_outcome_is_acknowledged) {
  // Being triggered, or triggered and not acknowledged, an entry is neither armed anew nor
  // disarmed: a report for it is always for what the client armed last.
  Gateway g;
  Client(g, A, 0, {asking(300)}).changes(arm(0), 1 * S);
  Pump pump{g, {{OFFSET, SET}}};
  g.control->tick(302 * S);  // offline: its read is queued
  Client back(g, A, 302 * S + 1, {asking(300)});
  CHECK(is_answer(back.changes(arm(0, OFFSET, 0x0003), 303 * S), ArmResult::REFUSED, ArmRefusal::TRIGGERED));
  CHECK(is_answer(back.send(simple(MessageType::DISARM, 0, 20), 303 * S), ArmResult::REFUSED, ArmRefusal::TRIGGERED));
  pump.run(304 * S, 310 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));  // the triggering under way, as it was armed
  CHECK(is_answer(back.changes(arm(0, OFFSET, 0x0003), 311 * S), ArmResult::REFUSED, ArmRefusal::TRIGGERED));
  CHECK(is_answer(back.send(simple(MessageType::ACK_TRIGGERED, 0, 21), 312 * S), ArmResult::DISARMED));
  CHECK(is_answer(back.changes(arm(0, OFFSET, 0x0003), 313 * S), ArmResult::ARMED));
}

TEST(failsafe_an_entry_that_triggers_once_a_client_is_back_is_reported_at_once) {
  // The entry under way as a session starts isn't in its WELCOME: it is reported as it
  // finishes, not only at the next one.
  Gateway g;
  Client(g, A, 0, {asking(300)}).changes(arm(0), 1 * S);
  Pump pump{g, {{OFFSET, 0x0001}}};  // set at the pump meanwhile
  g.control->tick(302 * S);          // its read is queued
  Client back(g, A, 302 * S + 1, {asking(300)});
  CHECK(back.after_welcome.empty());
  pump.cycle(303 * S);
  std::vector<tgw::Message> reports;
  for (const auto &m : decoded_to(pump.sent, A)) {
    if (m.type == MessageType::TRIGGERED)
      reports.push_back(m);
  }
  CHECK(reports.size() == 1);
  if (reports.size() == 1)
    CHECK(is_triggered(reports[0], 0, TriggeredOutcome::SKIPPED) && reports[0].read == 0x0001);
}

TEST(failsafe_kept_through_a_restart_of_the_gateway) {
  auto store = std::make_shared<Store>();
  {
    Gateway g(store);
    Client client(g, A, 0, {asking()});
    CHECK(client.changes(arm(), 1 * S).empty());  // not confirmed until it is kept
    // Handed over at once: the gateway may reboot right after, the client gone.
    CHECK(store->saved && store->saved->client_count == 1 && store->saved->clients[0].armed_count == 1 &&
          store->saved->clients[0].armed[0].reg == OFFSET);
    CHECK(is_answer(written(g, A, 1 * S + 10), ArmResult::ARMED));
  }
  {
    Gateway restarted(store);  // the fail-safe timeout counts from the restart
    Pump pump{restarted, {{OFFSET, SET}}};
    pump.run(0, 899 * S, 60 * S);
    CHECK(pump.writes.empty());
    pump.run(901 * S, 910 * S);
    CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
  }
  // Triggered and kept at once: a second restart reports it, and doesn't trigger it again.
  Gateway again(store);
  Pump pump{again, {{OFFSET, SET}}};
  pump.run(901 * S, 910 * S);
  CHECK(pump.writes.empty());
  Client back(again, A, 1000 * S, {asking()});
  CHECK(back.after_welcome.size() == 1);
  if (back.after_welcome.size() == 1)
    CHECK(is_triggered(back.after_welcome[0], 0, TriggeredOutcome::RESTORED) &&
          back.after_welcome[0].triggered_us == 0);
}

TEST(failsafe_stopping_mid_triggering_keeps_the_entry_armed) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client(g, A, 0, {asking()}).changes(arm(), 1 * S);
  written(g, A, 1 * S);
  g.control->tick(901 * S);  // its read is queued
  g.control->shutdown(902 * S);
  CHECK(store->saved && store->saved->client_count == 1 && store->saved->clients[0].armed_count == 1 &&
        store->saved->clients[0].armed[0].number == 0);
}

TEST(failsafe_a_restart_during_a_triggering_triggers_it_again) {
  for (bool past_read : {false, true}) {
    auto store = firing_saved(past_read);
    Gateway restarted(store);
    Pump pump{restarted, {{OFFSET, SET}}};  // still as the client left it
    pump.run(0, 310 * S);
    CHECK_MSG((pump.writes == Writes{{OFFSET, FOUND}}), past_read ? "past the read" : "at the read");
    Client back(restarted, A, 1000 * S, {asking()});
    CHECK(back.after_welcome.size() == 1);
    if (back.after_welcome.size() == 1)
      CHECK(is_triggered(back.after_welcome[0], 0, TriggeredOutcome::RESTORED));
  }
}

TEST(failsafe_after_a_restart_a_register_already_back_or_changed_isnt_written) {
  for (auto [value, outcome] : {std::make_pair(FOUND, TriggeredOutcome::RESTORED),
                                std::make_pair(uint32_t(0x0001), TriggeredOutcome::SKIPPED)}) {
    auto store = firing_saved(true);
    Gateway restarted(store);
    // The write before the restart went through, or someone set the register meanwhile.
    Pump pump{restarted, {{OFFSET, value}}};
    pump.run(0, 310 * S);
    CHECK(pump.writes.empty());
    CHECK(pump.registers[OFFSET] == value);
    Client back(restarted, A, 1000 * S, {asking()});
    CHECK(back.after_welcome.size() == 1);
    if (back.after_welcome.size() == 1)
      CHECK(is_triggered(back.after_welcome[0], 0, outcome) && back.after_welcome[0].read == value);
  }
}

TEST(failsafe_a_4_byte_entry_compares_both_words) {
  Gateway g;
  Client client(g, A, 0, {asking(300)});
  tgw::Message m = arm(0, 47212, 0x00010002, 0x00030004);
  m.width = 4;
  CHECK(is_answer(client.send(m, 1 * S), ArmResult::ARMED));
  Pump pump{g, {{47212, 0x00050002}}};  // the low word as set, the high one not
  pump.run(302 * S, 310 * S);
  CHECK(pump.writes.empty());
  Client back(g, A, 400 * S, {asking(300)});
  CHECK(back.after_welcome.size() == 1);
  if (back.after_welcome.size() == 1)
    CHECK(is_triggered(back.after_welcome[0], 0, TriggeredOutcome::SKIPPED) &&
          back.after_welcome[0].read == 0x00050002);
}

// --- each client its own ------------------------------------------------------------------

TEST(failsafe_granted_only_to_a_client_that_says_who_it_is) {
  Gateway g;
  Client anonymous(g, A, 0, {asking()}, {});
  CHECK(failsafe_option(anonymous.welcome).empty());
  CHECK(is_answer(anonymous.changes(arm(), 1 * S), ArmResult::REFUSED, ArmRefusal::NOT_GRANTED));
}

TEST(failsafe_two_clients_entries_of_one_number_are_each_their_own) {
  Gateway g;
  Client thermaestro(g, A, 0, {asking()});
  Client rig(g, B, 0, {asking()}, RIG);
  thermaestro.changes(arm(0), 1 * S);
  rig.changes(arm(0, 47376, 0xFF6A, 0x0096), 2 * S);
  rig.send(simple(MessageType::DISARM, 0, 30), 3 * S);  // the test tool restores its own
  Pump pump{g, {{OFFSET, SET}, {47376, 0xFF6A}}};
  pump.run(904 * S, 910 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));  // Thermaestro's entry 0: not replaced, not dropped
}

TEST(failsafe_another_client_talking_doesnt_keep_a_offline_ones_entries_from_firing) {
  Gateway g;
  Client(g, A, 0, {asking()}).changes(arm(0), 1 * S);
  Client rig(g, B, 0, {asking()}, RIG);
  rig.changes(arm(0, 47376, 0xFF6A, 0x0096), 1 * S);
  Pump pump{g, {{OFFSET, SET}, {47376, 0xFF6A}}};
  for (uint64_t t = 60; t < 1200; t += 60) {
    rig.send(simple(MessageType::KEEPALIVE), t * S);
    pump.run(t * S, t * S + 10 * S);
  }
  CHECK(
      (pump.writes == Writes{{OFFSET, FOUND}}));  // Thermaestro's, after its own fail-safe timeout; not the test tool's
}

TEST(failsafe_a_client_back_from_another_address_is_the_same_client) {
  // A restart of Thermaestro binds another port: its entries are still its own.
  Gateway g;
  Client(g, A, 0, {asking()}).changes(arm(0), 1 * S);
  Pump pump{g, {{OFFSET, SET}}};
  Client back(g, C, 600 * S, {asking()});
  CHECK(test::hex(failsafe_option(back.welcome)) == test::hex({0x84, 0x03, 16, 1, 0}));  // its entry, held for it
  pump.run(901 * S, 1400 * S, 60 * S);
  CHECK(pump.writes.empty());                // its fail-safe timeout started again at 600 s
  Client again(g, C, 1401 * S, {asking()});  // its lease ended meanwhile
  CHECK(is_answer(again.send(simple(MessageType::DISARM, 0, 31), 1401 * S), ArmResult::DISARMED));
  pump.run(1402 * S, 4000 * S, 60 * S);
  CHECK(pump.writes.empty());
}

TEST(failsafe_a_report_goes_to_its_own_client_only) {
  Gateway g;
  Client(g, A, 0, {asking(300)}).changes(arm(0), 1 * S);
  Pump pump{g, {{OFFSET, SET}}};
  Client rig(g, B, 0, {asking()}, RIG);
  for (uint64_t t = 60; t < 400; t += 60) {
    rig.send(simple(MessageType::KEEPALIVE), t * S);
    pump.run(t * S, t * S + 10 * S);
  }
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
  for (const auto &m : decoded_to(pump.sent, B))
    CHECK(m.type != MessageType::TRIGGERED);
  rig.send(simple(MessageType::ACK_TRIGGERED, 0, 32), 401 * S);  // the rig's entry 0 has no report: no effect
  Client back(g, A, 402 * S, {asking(300)});
  CHECK(back.after_welcome.size() == 1);
  if (back.after_welcome.size() == 1)
    CHECK(is_triggered(back.after_welcome[0], 0, TriggeredOutcome::RESTORED));
  Client rig_again(g, B, 403 * S, {asking()}, RIG);
  CHECK(rig_again.after_welcome.empty());
}

TEST(failsafe_entries_kept_through_a_restart_are_only_their_own_clients) {
  // Saved for a client that hasn't come back, its id all zero bytes: the first client to come
  // doesn't take them over, and they trigger after their own fail-safe timeout.
  auto store = std::make_shared<Store>();
  tgw::FailsafeSaved saved{};
  saved.magic = tgw::FailsafeSaved::MAGIC;
  saved.client_count = 1;
  auto &c = saved.clients[0];
  c.failsafe_s = 300;
  c.armed_count = 1;
  auto &a = c.armed[0];
  a.number = 3;
  a.width = 2;
  a.reg = OFFSET;
  a.expected = SET;
  auto frame = write_request(OFFSET, FOUND);
  std::memcpy(a.frame, frame.data(), frame.size());
  a.wrote = 1;
  store->saved = saved;
  Gateway g(store);
  Client first(g, A, 0, {asking(300)});
  CHECK(test::hex(failsafe_option(first.welcome)) == test::hex({0x2C, 0x01, 16, 0, 0}));  // nothing held for it
  CHECK(is_answer(first.send(simple(MessageType::DISARM, 3, 33), 1 * S), ArmResult::DISARMED));
  Pump pump{g, {{OFFSET, SET}}};
  pump.run(2 * S, 310 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
  Client back(g, B, 400 * S, {asking(300)}, std::vector<uint8_t>(16, 0));
  CHECK(back.after_welcome.size() == 1);
  if (back.after_welcome.size() == 1)
    CHECK(is_triggered(back.after_welcome[0], 3, TriggeredOutcome::RESTORED));
}

TEST(failsafe_no_failsafe_for_a_client_past_those_held_for) {
  Gateway g;
  for (uint8_t n = 0; n < tgw::Failsafe::MAX_CLIENTS; n++) {
    Client held(g, A, n * S, {asking()}, std::vector<uint8_t>(16, n));
    held.changes(arm(0), n * S + 1);
    held.send(simple(MessageType::BYE), n * S + 2);
  }
  Client late(g, A, 10 * S, {asking()}, std::vector<uint8_t>(16, 0xEE));
  CHECK(failsafe_option(late.welcome).empty());
  Client again(g, B, 11 * S, {asking()}, std::vector<uint8_t>(16, 0));
  CHECK(!failsafe_option(again.welcome).empty());  // one it holds for
}

TEST(failsafe_an_arm_past_the_clients_held_for_is_refused) {
  // Granted while there was room, and another took it meanwhile.
  Gateway g;
  for (uint8_t n = 0; size_t(n) + 1 < tgw::Failsafe::MAX_CLIENTS; n++) {
    Client held(g, A, n * S, {asking()}, std::vector<uint8_t>(16, n));
    held.changes(arm(0), n * S + 1);
    held.send(simple(MessageType::BYE), n * S + 2);
  }
  Client first(g, A, 10 * S, {asking()}, std::vector<uint8_t>(16, 0xE0));
  Client second(g, B, 10 * S, {asking()}, std::vector<uint8_t>(16, 0xE1));
  CHECK(is_answer(first.changes(arm(0), 11 * S), ArmResult::ARMED));
  CHECK(is_answer(second.changes(arm(0), 12 * S), ArmResult::REFUSED, ArmRefusal::NO_ROOM));
}

TEST(failsafe_a_client_whose_entry_is_being_triggered_keeps_its_place) {
  // Its last entry is neither armed nor reported while it is triggered, but is kept as armed:
  // another client taking its place would make one more than there is room to keep.
  auto store = std::make_shared<Store>();
  Gateway g(store);
  const tgw::Peer W{0x140200C0, 1}, L{0x140200C0, 2};
  const std::vector<uint8_t> offline(16, 0xD0), other(16, 0xE1);
  Client(g, W, 0, {asking()}, other);  // granted while there's room
  Client leaving(g, L, 0, {asking(300)}, offline);
  for (uint8_t n = 0; size_t(n) + 1 < tgw::Failsafe::MAX_CLIENTS; n++) {
    const tgw::Peer P{0x0A0200C0, uint16_t(41000 + n)};
    Client held(g, P, 0, {asking()}, std::vector<uint8_t>(16, n));
    held.changes(arm(0), 1 * S);
    CHECK(is_answer(written(g, P, 1 * S), ArmResult::ARMED));
    held.send(simple(MessageType::BYE), 1 * S + 1);
  }
  leaving.changes(arm(0), 1 * S);
  CHECK(is_answer(written(g, L, 1 * S), ArmResult::ARMED));
  g.control->tick(302 * S);                          // its read is out
  CHECK(armed_numbers(g, offline).empty());          // being triggered, not armed
  Client waiting(g, W, 303 * S, {asking()}, other);  // known, so granted again
  CHECK(!failsafe_option(waiting.welcome).empty());
  CHECK(is_answer(waiting.changes(arm(0), 303 * S + 1), ArmResult::REFUSED, ArmRefusal::NO_ROOM));
  Client late(g, C, 303 * S, {asking()}, std::vector<uint8_t>(16, 0xEE));
  CHECK(failsafe_option(late.welcome).empty());
  g.control->shutdown(304 * S);
  CHECK(store->saved && store->saved->client_count == tgw::Failsafe::MAX_CLIENTS);
  bool kept = false;
  for (size_t i = 0; store->saved && i < store->saved->client_count; i++) {
    const auto &c = store->saved->clients[i];
    kept = kept || (std::memcmp(c.id, offline.data(), 16) == 0 && c.armed_count == 1);
  }
  CHECK(kept);
}

TEST(failsafe_an_arm_is_confirmed_once_it_is_kept) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client client(g, A, 0, {asking()});
  CHECK(client.changes(arm(0), 1 * S).empty());
  CHECK(client.changes(arm(1, 47376, 0xFF6A, 0x0096), 1 * S).empty());
  auto answers = written(g, A, 1 * S + 20000);
  CHECK(answers.size() == 2);
  if (answers.size() == 2) {
    CHECK(answers[0].type == MessageType::ARMED && answers[0].entry == 0 && answers[0].id == 10);
    CHECK(answers[1].type == MessageType::ARMED && answers[1].entry == 1 && answers[1].id == 11);
    CHECK(answers[1].result == static_cast<uint8_t>(ArmResult::ARMED) && answers[1].gw_time_us == 1 * S + 20000);
  }
  CHECK(written(g, A, 2 * S).empty());  // each answered once
}

TEST(failsafe_an_arm_that_cant_be_kept_is_refused_and_not_armed) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client client(g, A, 0, {asking()});
  client.changes(arm(0), 1 * S);
  CHECK(is_answer(written(g, A, 1 * S + 20000, false), ArmResult::REFUSED, ArmRefusal::NOT_STORED));
  CHECK(armed_numbers(g).empty());
  Pump pump{g, {{OFFSET, SET}}};
  pump.run(901 * S, 910 * S);
  CHECK(pump.writes.empty());  // not armed: the client doesn't make the change
}

TEST(failsafe_a_report_nobody_acknowledges_is_dropped_in_time) {
  Gateway g;
  Client(g, A, 0, {asking(300)}, RIG).changes(arm(0), 1 * S);
  Pump pump{g, {{OFFSET, SET}}};
  pump.run(302 * S, 310 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
  const auto &clients = g.failsafe().clients();
  CHECK(clients.count(id(RIG)) == 1);
  if (clients.count(id(RIG)) == 0)
    return;
  uint64_t stored_us = clients.at(id(RIG)).triggered.at(0).stored_us;
  g.control->tick(stored_us + tgw::Failsafe::REPORT_KEPT_US - S);
  CHECK(g.failsafe().clients().count(id(RIG)) == 1);
  g.control->tick(stored_us + tgw::Failsafe::REPORT_KEPT_US);
  CHECK(g.failsafe().clients().count(id(RIG)) == 0);  // nothing left for it: forgotten
  Client back(g, A, stored_us + tgw::Failsafe::REPORT_KEPT_US + S, {asking(300)}, RIG);
  CHECK(back.after_welcome.empty());
}

// The gateway's loop reads the time once, handles the datagrams that came in at times read
// after it, and may then tick with the time it read first. A client heard after that time
// isn't offline, nor is a report kept after it old.

TEST(failsafe_a_client_heard_after_the_ticks_time_isnt_offline) {
  Gateway g;
  Client client(g, A, 60 * S, {asking(), lasting()});
  client.changes(arm(), 600 * S + 5000);
  Pump pump{g, {{OFFSET, SET}}};
  g.control->tick(600 * S);
  pump.cycle(600 * S);
  pump.run(601 * S, 620 * S);
  CHECK(pump.writes.empty());
  CHECK(armed_numbers(g) == std::set<uint8_t>{0});
}

TEST(failsafe_a_client_holding_nothing_heard_after_the_ticks_time_isnt_forgotten) {
  Gateway g;
  Client client(g, A, 60 * S, {asking(), lasting()});
  client.send(simple(MessageType::KEEPALIVE), 600 * S + 5000);
  g.control->tick(600 * S);
  CHECK(g.failsafe().clients().count(id(THERMAESTRO)) == 1);
}

TEST(failsafe_a_report_kept_after_the_ticks_time_isnt_dropped) {
  Gateway g;
  Client(g, A, 0, {asking(300)}, RIG).changes(arm(0), 1 * S);
  Pump pump{g, {{OFFSET, SET}}};
  pump.run(302 * S, 310 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
  const auto &clients = g.failsafe().clients();
  if (clients.count(id(RIG)) == 0 || clients.at(id(RIG)).triggered.count(0) == 0) {
    CHECK(false);
    return;
  }
  uint64_t stored_us = clients.at(id(RIG)).triggered.at(0).stored_us;
  g.control->tick(stored_us - 5000);
  auto rig = g.failsafe().clients().find(id(RIG));
  CHECK(rig != g.failsafe().clients().end() && rig->second.triggered.count(0) == 1);
}

TEST(since_us_is_never_negative) {
  CHECK(tgw::since_us(10, 4) == 6);
  CHECK(tgw::since_us(4, 4) == 0);
  CHECK(tgw::since_us(4, 10) == 0);
  CHECK(tgw::since_us(0, UINT64_MAX) == 0);
  CHECK(tgw::since_us(UINT64_MAX, 0) == UINT64_MAX);
}

// What a client can be sure of after it has given a request up, and as it comes back. Case for case
// as the Python gateway's test_late.py.

namespace {

std::vector<uint8_t> on_its_way(Client &client, const tgw::Message &msg) {
  return tgw::encode(msg, client.key.data(), ++client.seq);
}

tgw::Message write_of(uint32_t value = 7, uint16_t ttl_ms = 1000) {
  tgw::Message m;
  m.type = MessageType::REQUEST;
  m.id = 50;
  m.address = 0x20;
  m.token = 0x6B;
  m.request_flags = 1;  // EXPECT_ANSWER
  m.ttl_ms = ttl_ms;
  m.answer_timeout_ms = 5000;
  m.frame = write_request(OFFSET, value);
  return m;
}

// Whether the pump is sent what arrives now, half a second later: well within its time.
bool carried_out(Gateway &g, const std::vector<uint8_t> &datagram, uint64_t now_us, const tgw::Peer &from = A) {
  g.control->handle(datagram.data(), datagram.size(), from, now_us);
  Pump pump{g, {{OFFSET, SET}}};
  pump.cycle(now_us + S / 2);
  return !pump.writes.empty();
}

}  // namespace

TEST(late_a_requests_time_counts_from_when_it_arrives) {
  Gateway g;
  Client client(g, A, 0);
  CHECK(carried_out(g, on_its_way(client, write_of()), 79 * S));
}

TEST(late_without_a_key_nothing_ever_refuses_one) {
  Gateway g(nullptr, false);
  tgw::Message hello;
  hello.type = MessageType::HELLO;
  hello.id = 1;
  auto first = tgw::encode(hello);
  auto late = tgw::encode(write_of());
  g.control->handle(first.data(), first.size(), A, 0);
  auto cancel = tgw::encode(simple(MessageType::CANCEL, 0, 50));
  g.control->handle(cancel.data(), cancel.size(), A, 20 * S);
  g.control->handle(first.data(), first.size(), A, 30 * S);
  CHECK(carried_out(g, late, 79 * S));
  CHECK(carried_out(g, late, 81 * S));
}

TEST(late_once_a_later_message_is_answered_nothing_sent_before_it_is_taken) {
  Gateway g;
  Client client(g, A, 0);
  auto late = on_its_way(client, write_of());
  auto answer = client.send(simple(MessageType::CANCEL, 0, 50), 20 * S);
  CHECK(answer.size() == 1 && answer[0].type == MessageType::ERROR && answer[0].id == 50 &&
        answer[0].code == static_cast<uint16_t>(tgw::ErrorCode::UNKNOWN_REQUEST));
  CHECK(!carried_out(g, late, 79 * S));
}

TEST(late_one_that_waits_there_is_canceled_and_doesnt_come_twice) {
  Gateway g;
  Client client(g, A, 0);
  auto sent = on_its_way(client, write_of(7, 60000));
  g.control->handle(sent.data(), sent.size(), A, 1 * S);
  auto answer = client.send(simple(MessageType::CANCEL, 0, 50), 2 * S);
  CHECK(answer.size() == 1 && answer[0].type == MessageType::FATE &&
        answer[0].stage == static_cast<uint8_t>(tgw::Stage::DROPPED) &&
        answer[0].detail == static_cast<uint16_t>(tgw::DropReason::CANCELLED));
  CHECK(!carried_out(g, sent, 3 * S));
}

TEST(late_a_message_still_unanswered_rules_nothing_out) {
  Gateway g;
  Client client(g, A, 0);
  auto late = on_its_way(client, write_of());
  on_its_way(client, simple(MessageType::CANCEL, 0, 50));  // lost
  CHECK(carried_out(g, late, 79 * S));
}

TEST(late_sent_right_after_an_answer_it_comes_within_the_lease_or_never) {
  for (uint64_t arrives_s : {29, 31}) {
    Gateway g;
    Client client(g, A, 15 * S, {tgw::Option::u16(Tag::LEASE_S, 10)});
    auto earlier = on_its_way(client, simple(MessageType::KEEPALIVE));
    CHECK(client.send(simple(MessageType::CANCEL, 0, 9), 20 * S).size() == 1);
    auto late = on_its_way(client, write_of());
    for (uint64_t t = 21; t < arrives_s; t++) {
      g.control->handle(earlier.data(), earlier.size(), A, t * S);  // refused, and renews nothing
      g.control->tick(t * S);
    }
    g.control->tick(arrives_s * S);
    CHECK(carried_out(g, late, arrives_s * S) == (arrives_s == 29));
  }
}

TEST(late_a_new_session_from_the_same_address_ends_the_one_before) {
  Gateway g;
  Client before(g, A, 0);
  before.seq = 100;
  auto late = on_its_way(before, write_of());
  g.drawn = 1;
  Client again(g, A, 20 * S);
  CHECK(before.key != again.key);
  CHECK(!carried_out(g, late, 79 * S));
}

TEST(late_nor_is_what_waits_in_the_earlier_one_carried_out) {
  Gateway g;
  Client before(g, A, 0);
  before.send(write_of(7, 60000), 1 * S);
  Client again(g, A, 20 * S);
  Pump pump{g, {{OFFSET, SET}}};
  pump.cycle(21 * S);
  CHECK(pump.writes.empty());
}

TEST(late_one_from_another_address_doesnt) {
  Gateway g;
  Client before(g, A, 0);
  auto late = on_its_way(before, write_of());
  Client again(g, B, 20 * S);
  again.send(simple(MessageType::CANCEL, 0, 50), 21 * S);
  CHECK(carried_out(g, late, 79 * S));
}

TEST(late_a_late_datagram_keeps_the_earlier_session_going) {
  Gateway g;
  Client before(g, A, 0);
  auto first = on_its_way(before, simple(MessageType::KEEPALIVE)), second = on_its_way(before, write_of());
  g.control->handle(first.data(), first.size(), A, 119 * S);
  g.control->tick(200 * S);
  CHECK(carried_out(g, second, 201 * S));
}

TEST(late_the_earlier_sessions_own_key_ends_it_whatever_was_sent) {
  Gateway g;
  Client before(g, A, 0);
  auto late = on_its_way(before, write_of());
  before.seq = 0xFFFFFFFE;
  CHECK(before.send(simple(MessageType::CANCEL, 0, 1), 20 * S).size() == 1);
  CHECK(!carried_out(g, late, 79 * S));
}

TEST(late_a_gateway_started_again_takes_nothing_from_before) {
  Gateway old;
  Client before(old, A, 0);
  auto late = on_its_way(before, write_of());
  Gateway g;
  CHECK(!carried_out(g, late, 1 * S));
}

TEST(late_the_counts_and_reports_say_nothing_of_an_entry_being_triggered) {
  Gateway g;
  Client(g, A, 0, {asking(300)}).changes(arm(0), 1 * S);
  Pump pump{g, {{OFFSET, SET}}};
  g.control->tick(302 * S);
  Client back(g, B, 303 * S, {asking(300)});
  CHECK(test::hex(failsafe_option(back.welcome)) == test::hex({0x2C, 0x01, 16, 0, 0}));
  CHECK(back.after_welcome.empty());
  pump.cycle(304 * S, {0x69});
  CHECK(pump.writes.empty());
  pump.cycle(308 * S, {0x6B});  // the write waited 4 s for its token
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
}

TEST(late_the_entry_itself_says_whether_it_is_being_triggered) {
  for (bool arms : {false, true}) {
    Gateway g;
    Client(g, A, 0, {asking(300)}).changes(arm(0), 1 * S);
    Pump pump{g, {{OFFSET, SET}}};
    g.control->tick(302 * S);
    Client back(g, B, 303 * S, {asking(300)});
    auto ask = arms ? arm(0) : simple(MessageType::DISARM, 0, 20);
    CHECK(is_answer(back.send(ask, 303 * S + 1), ArmResult::REFUSED, ArmRefusal::TRIGGERED));
    pump.cycle(304 * S, {0x69});
    CHECK(is_answer(back.send(ask, 305 * S), ArmResult::REFUSED, ArmRefusal::TRIGGERED));
    pump.cycle(306 * S, {0x6B});
    CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
    CHECK(is_answer(back.send(ask, 307 * S), ArmResult::REFUSED, ArmRefusal::TRIGGERED));
    back.send(simple(MessageType::ACK_TRIGGERED, 0, 21), 308 * S);
    CHECK(is_answer(back.send(ask, 309 * S), arms ? ArmResult::ARMED : ArmResult::DISARMED));
    pump.run(310 * S, 500 * S);
    CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
  }
}

TEST(late_an_entry_waiting_its_turn_to_trigger_isnt_triggered_once_disarmed) {
  Gateway g;
  Client first(g, A, 0, {asking(300)});
  first.changes(arm(0), 1 * S);
  first.changes(arm(1, 47012, 5, 9), 1 * S);
  Pump pump{g, {{OFFSET, SET}, {47012, 5}}};
  g.control->tick(302 * S);
  Client back(g, B, 303 * S, {asking(300)});
  CHECK(is_answer(back.send(simple(MessageType::DISARM, 1, 20), 304 * S), ArmResult::DISARMED));
  pump.run(305 * S, 400 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
}

// --- What was confirmed, after the gateway lost power ------------------------------------------

namespace {

// Its answer, whether it comes at once or only once what it says is kept.
std::vector<tgw::Message> kept_answer(Gateway &g, Client &client, const tgw::Message &msg, uint64_t now_us,
                                      bool ok = true) {
  auto answers = client.send(msg, now_us);
  auto later = written(g, client.addr, now_us + 10, ok);
  answers.insert(answers.end(), later.begin(), later.end());
  return answers;
}

// All a client is told of its entries as it comes: armed, triggered, and how many reports.
std::vector<size_t> told(const Client &client) {
  auto option = failsafe_option(client.welcome);
  if (option.size() < 5)
    return {};
  return {option[3], option[4], client.after_welcome.size()};
}

// Armed and offline for its time, restored, and reported to the client that is back.
std::unique_ptr<Client> restored(Gateway &g) {
  Client client(g, A, 0, {asking(300)});
  client.changes(arm(), 1 * S);
  written(g, A, 1 * S);
  Pump pump{g, {{OFFSET, SET}}};
  pump.run(302 * S, 304 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
  return std::make_unique<Client>(g, A, 310 * S, std::vector<tgw::Option>{asking(300)});
}

tgw::Option lease(uint16_t seconds) {
  return tgw::Option::u16(Tag::LEASE_S, seconds);
}

}  // namespace

TEST(power_a_disarmed_entry_doesnt_come_back) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client client(g, A, 0, {asking()});
  client.changes(arm(), 1 * S);
  written(g, A, 1 * S);
  auto answers = kept_answer(g, client, simple(MessageType::DISARM, 0, 20), 2 * S);
  if (!is_answer(answers, ArmResult::DISARMED))
    return;              // then this isn't the defect, and the run says so
  Gateway after(store);  // a person has chosen the very value it was armed for
  Pump pump{after, {{OFFSET, SET}}};
  pump.run(0, 910 * S);
  CHECK(pump.writes.empty());
}

TEST(power_nor_after_the_gateway_was_stopped_or_ten_minutes_passed) {
  for (bool stopped : {true, false}) {
    auto store = std::make_shared<Store>();
    Gateway g(store);
    Client client(g, A, 0, {asking()});
    client.changes(arm(), 1 * S);
    written(g, A, 1 * S);
    kept_answer(g, client, simple(MessageType::DISARM, 0, 20), 2 * S);
    if (stopped)
      g.control->shutdown(3 * S);
    else
      g.control->tick(602 * S);
    Gateway after(store);
    CHECK((told(Client(after, A, 0, {asking()})) == std::vector<size_t>{0, 0, 0}));
  }
}

TEST(power_an_acknowledged_report_doesnt_come_back) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  auto client = restored(g);
  kept_answer(g, *client, simple(MessageType::ACK_TRIGGERED, 0, 21), 311 * S);
  Gateway after(store);
  CHECK((told(Client(after, A, 0, {asking()})) == std::vector<size_t>{0, 0, 0}));
}

TEST(power_a_granted_timeout_is_kept) {
  auto store = std::make_shared<Store>();
  {
    Gateway g(store);
    Client(g, A, 0, {asking(300)}).changes(arm(), 1 * S);
    written(g, A, 1 * S);
  }
  {
    Gateway g(store);
    Client longer(g, A, 0, {asking(7200)});
    CHECK(failsafe_option(longer.welcome)[0] == (7200 & 0xFF));
    CHECK(failsafe_option(longer.welcome)[3] == 1);
  }
  Gateway after(store);
  Pump pump{after, {{OFFSET, SET}}};
  pump.run(0, 1000 * S);
  CHECK(pump.writes.empty());
}

TEST(power_a_disarm_that_cant_be_kept_isnt_confirmed) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client client(g, A, 0, {asking()});
  client.changes(arm(), 1 * S);
  written(g, A, 1 * S);
  auto answers = kept_answer(g, client, simple(MessageType::DISARM, 0, 20), 2 * S, false);
  CHECK(is_answer(answers, ArmResult::REFUSED, ArmRefusal::NOT_STORED));
}

TEST(power_an_acknowledgment_that_cant_be_kept_isnt_confirmed) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  auto client = restored(g);
  auto answers = kept_answer(g, *client, simple(MessageType::ACK_TRIGGERED, 0, 21), 311 * S, false);
  CHECK(is_answer(answers, ArmResult::REFUSED, ArmRefusal::NOT_STORED));
}

TEST(power_a_refused_disarm_or_acknowledgment_changes_nothing) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client client(g, A, 0, {asking()});
  client.changes(arm(), 1 * S);
  written(g, A, 1 * S);
  kept_answer(g, client, simple(MessageType::DISARM, 0, 20), 2 * S, false);
  CHECK(armed_numbers(g) == std::set<uint8_t>{0});
  Gateway other(std::make_shared<Store>());
  auto back = restored(other);
  kept_answer(other, *back, simple(MessageType::ACK_TRIGGERED, 0, 21), 311 * S, false);
  CHECK(other.failsafe().counts(id(THERMAESTRO)).second == 1);
}

TEST(power_a_disarm_of_what_may_only_be_on_the_disk_is_kept_too) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client client(g, A, 0, {asking()});
  client.changes(arm(), 1 * S);  // the store has it, and that it will stay couldn't be made sure of
  CHECK(is_answer(written(g, A, 1 * S, false), ArmResult::REFUSED, ArmRefusal::NOT_STORED));
  CHECK(client.send(simple(MessageType::DISARM, 0, 20), 2 * S).empty());
  CHECK(is_answer(written(g, A, 2 * S), ArmResult::DISARMED));
  Gateway after(store);
  CHECK((told(Client(after, A, 0, {asking()})) == std::vector<size_t>{0, 0, 0}));
}

TEST(power_several_that_couldnt_be_kept_go_back_newest_first) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client client(g, A, 0, {asking()});
  client.changes(arm(0, OFFSET, 1), 1 * S);
  written(g, A, 1 * S);
  client.send(simple(MessageType::DISARM, 0, 20), 2 * S);
  client.changes(arm(0, OFFSET, 2), 2 * S);
  client.changes(arm(0, OFFSET, 3), 2 * S);
  CHECK(written(g, A, 2 * S, false).size() == 3);
  CHECK(g.failsafe().clients().at(id(THERMAESTRO)).armed.at(0).expected == 1);
}

// Nor is the one before confirmed: which of the two the store has isn't known.
TEST(power_a_timeout_that_cant_be_kept_isnt_granted) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client(g, A, 0, {asking(300)}).changes(arm(), 1 * S);
  written(g, A, 1 * S);
  Client longer(g, A, 2 * S, {asking(7200)}, THERMAESTRO, false);
  CHECK(failsafe_option(longer.welcome).empty());
  CHECK(!(opt(longer.welcome, Tag::FEATURES) & tgw::feature::CONFIRMED_IS_STORED));
}

TEST(power_a_grant_that_waits_isnt_told_by_a_second_hello_either) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client(g, A, 0, {asking(300)}).changes(arm(), 1 * S);
  written(g, A, 1 * S);
  tgw::Message hello;
  hello.type = MessageType::HELLO;
  hello.id = 1;
  hello.options.push_back({static_cast<uint16_t>(static_cast<uint16_t>(Tag::CLIENT_NONCE) | tgw::CRITICAL), nonce()});
  hello.options.push_back(asking(7200));
  hello.options.push_back({static_cast<uint16_t>(Tag::CLIENT_ID), THERMAESTRO});
  auto data = tgw::encode(hello, psk().data(), 1);
  CHECK(g.control->handle(data.data(), data.size(), A, 2 * S).empty());
  CHECK(g.control->handle(data.data(), data.size(), A, 2 * S).empty());
  auto replies = written(g, A, 2 * S, false);
  CHECK(replies.size() == 1);  // the first session is gone, and gets none
  CHECK(replies.size() == 1 && failsafe_option(replies[0]).empty());
}

TEST(power_what_couldnt_be_kept_is_tried_again_soon) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client(g, A, 0, {asking(300)}).changes(arm(), 1 * S);
  written(g, A, 1 * S);
  auto on_disk = store->saved;
  Pump pump{g, {{OFFSET, SET}}};
  pump.run(302 * S, 304 * S);
  written(g, A, 304 * S, false);
  store->saved = on_disk;  // the outcome isn't there
  g.control->tick(315 * S);
  Gateway after(store);
  auto now = told(Client(after, A, 0, {asking()}));
  CHECK((now == std::vector<size_t>{0, 1, 1}));
}

TEST(power_only_a_gateway_that_keeps_what_it_confirms_says_so) {
  Gateway keeps(std::make_shared<Store>()), forgets, keyless(nullptr, false);
  CHECK(opt(Client(keeps, A, 0).welcome, Tag::FEATURES) & tgw::feature::CONFIRMED_IS_STORED);
  CHECK(!(opt(Client(forgets, A, 0).welcome, Tag::FEATURES) & tgw::feature::CONFIRMED_IS_STORED));
}

// --- What a client can tell of its entries -------------------------------------------------------

TEST(power_which_entry_is_missing_isnt_told) {
  for (bool arms : {false, true}) {
    std::vector<std::vector<size_t>> heard;
    for (uint8_t missing : {0, 1}) {
      auto store = std::make_shared<Store>();
      {
        Gateway g(store);
        Client client(g, A, 0, {asking()});
        client.changes(arm(0), 1 * S);
        client.changes(arm(1, 47012), 1 * S);
        written(g, A, 1 * S);
        kept_answer(g, client, simple(MessageType::DISARM, missing, 20), 2 * S);
        g.control->shutdown(3 * S);
      }
      Gateway after(store);
      Client back(after, A, 0, {asking()});
      auto now = told(back);
      for (uint8_t n : {0, 1}) {
        auto ask = arms ? arm(n, n == 0 ? OFFSET : 47012) : simple(MessageType::DISARM, n, 20);
        CHECK(is_answer(kept_answer(after, back, ask, 1 * S), arms ? ArmResult::ARMED : ArmResult::DISARMED));
      }
      heard.push_back(now);
    }
    CHECK(heard[0] == heard[1]);
    CHECK((heard[0] == std::vector<size_t>{1, 0, 0}));
  }
}

// --- When it restores ----------------------------------------------------------------------------

// Given a lease shorter than the timeout: nothing sent before can come in between, neither where
// the gateway stood still until then.
TEST(power_it_restores_only_once_the_clients_sessions_are_over) {
  for (bool held_up : {false, true}) {
    Gateway g;
    Client client(g, A, 0, {asking(300), lease(20)});
    client.changes(arm(), 1 * S);
    for (uint64_t t = held_up ? 302 : 2; t <= 302; t++)
      g.control->tick(t * S);
    Pump pump{g, {{OFFSET, SET}}};
    pump.cycle(303 * S, {0x69});
    client.send(write_of(7, 10000), 303 * S);
    pump.cycle(304 * S);
    CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
  }
}

TEST(power_a_change_sent_through_it_meanwhile_isnt_written_over) {
  Gateway g;
  Client(g, A, 0, {asking(300), lease(20)}).changes(arm(), 1 * S);
  g.control->tick(302 * S);
  Pump pump{g, {{OFFSET, SET}}};
  Client other(g, B, 303 * S, {}, RIG);
  other.send(write_of(7, 10000), 303 * S);
  pump.cycle(304 * S, {0x69});
  pump.cycle(305 * S, {0x6B});
  pump.run(306 * S, 312 * S);
  CHECK(pump.registers[OFFSET] == 7);
}

TEST(power_nor_one_sent_by_a_plain_program) {
  Gateway g;
  Client(g, A, 0, {asking(300), lease(20)}).changes(arm(), 1 * S);
  g.control->tick(302 * S);
  Pump pump{g, {{OFFSET, SET}}};
  g.engine.submit_plain(0x20, 0x6B, write_request(OFFSET, 7), 303 * S);
  pump.cycle(304 * S, {0x69});
  pump.run(305 * S, 312 * S);
  CHECK((pump.writes == Writes{{OFFSET, 7}}));
}

TEST(power_nor_one_to_the_register_beside_it_but_one_further_off_is_nothing_to_it) {
  for (int beside : {-1, 1, 2}) {
    Gateway g;
    Client(g, A, 0, {asking(300), lease(20)}).changes(arm(), 1 * S);
    g.control->tick(302 * S);
    Pump pump{g, {{OFFSET, SET}}};
    g.engine.submit_plain(0x20, 0x6B, write_request(OFFSET + beside, 7), 303 * S);
    pump.cycle(304 * S, {0x69});
    pump.cycle(305 * S, {0x6B, 0x6B});
    CHECK(pump.writes.size() == (beside == 2 ? 2 : 1));
    pump.registers[OFFSET] = beside == 2 ? FOUND : 7;  // what it did to this one, a reading tells
    pump.run(306 * S, 312 * S);
    CHECK(pump.writes.size() == (beside == 2 ? 2 : 1));
  }
}

// --- How old its reading may be ------------------------------------------------------------------

namespace {

// The entry's read is waiting for the pump, or is about to (`triggered` false).
struct Restoring {
  Gateway g;
  Pump pump{g, {{OFFSET, SET}}};

  explicit Restoring(bool triggered = true) {
    Client(g, A, 0, {asking(300), lease(20)}).changes(arm(), 1 * S);
    if (triggered)
      g.control->tick(302 * S);
  }

  // The pump takes what waits for this token, and says nothing of it yet.
  void takes(uint8_t token, uint64_t at_us) {
    const QueuedRequest *queued = g.engine.reply_for(0x20, token, at_us);
    CHECK(queued != nullptr);
    if (queued == nullptr)
      return;
    auto data = telegram(token, {});
    size_t len = queued->data.size();
    data.insert(data.end(), queued->data.begin(), queued->data.end());
    pump.exchange(data, tgw::Exchange::Reply::QUEUED, len, at_us, at_us);
  }

  void says(uint8_t command, const std::vector<uint8_t> &payload, uint64_t at_us) {
    pump.exchange(telegram(command, payload), tgw::Exchange::Reply::NONE, 0, at_us, 0);
  }

  static std::vector<uint8_t> still_set() {
    uint32_t value = SET;
    return {uint8_t(OFFSET),     uint8_t(OFFSET >> 8), uint8_t(value),
            uint8_t(value >> 8), uint8_t(value >> 16), uint8_t(value >> 24)};
  }

  // The pump takes the read, and answers it only later.
  void read(uint64_t taken_us, uint64_t answered_us) {
    const QueuedRequest *queued = g.engine.reply_for(0x20, 0x69, taken_us);
    CHECK(queued != nullptr);
    if (queued == nullptr)
      return;
    auto data = telegram(0x69, {});
    size_t len = queued->data.size();
    data.insert(data.end(), queued->data.begin(), queued->data.end());
    pump.exchange(data, tgw::Exchange::Reply::QUEUED, len, taken_us, taken_us);
    uint32_t value = pump.registers[OFFSET];
    pump.exchange(telegram(0x6A, {uint8_t(OFFSET), uint8_t(OFFSET >> 8), uint8_t(value), uint8_t(value >> 8), 0, 0}),
                  tgw::Exchange::Reply::NONE, 0, answered_us, 0);
  }
};

}  // namespace

// A write that passed while the pump was being asked: it answers with what it held when it was.
TEST(power_nor_one_that_passed_while_the_pump_was_being_asked) {
  for (uint16_t reg : {OFFSET, uint16_t(OFFSET + 1)}) {  // the one beside it carries this one's worth too
    Restoring r;
    Client(r.g, B, 303 * S, {}, RIG).writes(reg, 7, 303 * S);
    r.takes(0x69, 304 * S);
    r.takes(0x6B, 304 * S + 100000);
    r.says(0x6C, {0x01}, 304 * S + 200000);
    r.pump.registers[OFFSET] = 7;
    r.says(0x6A, r.still_set(), 304 * S + 300000);
    r.pump.run(305 * S, 312 * S);
    CHECK(r.pump.writes.empty());
    auto reports = r.g.failsafe().reports(id(THERMAESTRO), 313 * S);  // it asked again
    CHECK(reports.size() == 1 && is_triggered(reports[0], 0, TriggeredOutcome::SKIPPED) && reports[0].read == 7);
  }
}

// Until it is answered, or given up on, it may still be about to change the register.
TEST(power_nor_one_the_pump_took_before_and_does_only_after) {
  for (int n = 0; n < 4; n++) {
    bool answered = n % 2 == 0;
    Restoring r(false);
    Client(r.g, B, 300 * S, {}, RIG).writes(OFFSET + n / 2, 7, 300 * S);
    r.takes(0x6B, 300 * S + 500000);
    r.g.control->tick(302 * S);
    r.takes(0x69, 303 * S);
    r.says(0x6A, r.still_set(), 303 * S + 100000);
    r.pump.registers[OFFSET] = 7;
    if (answered)
      r.says(0x6C, {0x01}, 303 * S + 200000);
    else
      r.g.control->tick(305 * S + 500000);
    r.pump.cycle(305 * S + 600000, {0x6B});
    r.pump.run(306 * S, 320 * S);
    CHECK(r.pump.writes.empty());
  }
}

TEST(power_only_the_session_that_asked_is_answered) {
  Gateway g(std::make_shared<Store>());
  Client asked(g, A, 0, {asking()});
  Client other(g, B, 0, {asking()});  // the same client, from elsewhere
  CHECK(asked.changes(arm(), 1 * S).empty());
  auto out = g.control->saved(true, 1 * S);
  CHECK(is_answer(decoded_to(out, A), ArmResult::ARMED));
  CHECK(decoded_to(out, B).empty());
}

// Part of what the protocol promises, so not to be made longer in passing.
TEST(within_is_five_seconds) {
  CHECK(tgw::Failsafe::WITHIN_US == 5 * S);
}

// Counted from when the pump is asked: what it answers can't be older than that.
TEST(within_that_a_restore_is_written_or_not_at_all) {
  for (int64_t after : {-1, 0, 1}) {
    Restoring r;
    r.read(304 * S, 307 * S);
    r.pump.cycle(304 * S + tgw::Failsafe::WITHIN_US + after, {0x6B});
    CHECK(r.pump.writes.empty() == (after >= 0));
  }
}

TEST(within_that_its_answer_comes_or_it_is_asked_for_again) {
  Restoring r;
  r.read(304 * S, 304 * S + tgw::Failsafe::WITHIN_US - 500);
  r.pump.registers[OFFSET] = 3;
  r.pump.run(310 * S, 320 * S);
  CHECK(r.pump.writes.empty());
}

TEST(within_that_or_read_again_as_often_as_it_takes) {
  Restoring r;
  for (uint64_t t : {304, 311, 318}) {
    r.g.control->tick(t * S);
    r.pump.cycle(t * S, {0x69});
    r.pump.cycle((t + 6) * S, {0x6B});
  }
  CHECK(r.pump.writes.empty());
  r.pump.cycle(325 * S);
  CHECK((r.pump.writes == Writes{{OFFSET, FOUND}}));
}

TEST(within_a_minute_it_is_given_up_on_with_nothing_written) {
  Restoring r;
  for (uint64_t t = 304; t < 380; t += 7) {
    r.g.control->tick(t * S);
    r.pump.cycle(t * S, {0x69});
  }
  CHECK(r.pump.writes.empty());
  auto &triggered = r.g.failsafe().clients().at(id(THERMAESTRO)).triggered;
  CHECK(triggered.size() == 1 && triggered.at(0).outcome == TriggeredOutcome::NO_ANSWER);
}

// The gateway's loop may handle an answer at a time read before the one at which it was asked for.
TEST(within_an_answer_timed_before_its_question_is_no_older_for_it) {
  Restoring r;
  r.read(304 * S, 304 * S - 5000);
  r.pump.cycle(305 * S, {0x6B});
  CHECK((r.pump.writes == Writes{{OFFSET, FOUND}}));
}

// It comes in time, waits in a gateway that does nothing for a minute, and is the first thing looked
// at then.
TEST(late_nor_where_the_gateway_was_held_up_meanwhile) {
  Gateway g;
  Client client(g, A, 15 * S, {tgw::Option::u16(Tag::LEASE_S, 10)});
  auto late = on_its_way(client, write_of());
  CHECK(!carried_out(g, late, 80 * S));
}

// --- Whose the last write was ----------------------------------------------------------------------
//
// The gateway restores only what the last write it passed on has set. The number an entry is armed
// for, found there without that, may be anyone's.

namespace {

constexpr uint32_t ANOTHER = 3;

// Thermaestro's entry is armed, and its change isn't sent yet.
struct Last {
  std::shared_ptr<Store> store = std::make_shared<Store>();
  Gateway g{store};
  Client client{g, A, 0, {asking(), lasting()}};
  Pump pump{g, {{OFFSET, FOUND}}};

  Last() {
    client.send(arm(), 1 * S);
    written(g, A, 1 * S);
  }

  void sends(uint32_t value, uint64_t at_us, uint16_t reg = OFFSET) {
    client.writes(reg, value, at_us);
    pump.cycle(at_us);
  }

  void plain(uint32_t value, uint64_t at_us) {
    g.engine.submit_plain(0x20, 0x6B, write_request(OFFSET, value), at_us);
    pump.cycle(at_us);
  }

  // What the gateway says, once Thermaestro is gone, and what is there then.
  bool comes_to(TriggeredOutcome outcome, uint32_t value) {
    return comes_to(g, pump, outcome, value);
  }

  static bool comes_to(Gateway &g, Pump &pump, TriggeredOutcome outcome, uint32_t value) {
    pump.run(1000 * S, 1020 * S);
    pump.run(1900 * S, 1920 * S);
    auto reports = g.failsafe().reports(id(THERMAESTRO), 1921 * S);
    return reports.size() == 1 && is_triggered(reports[0], 0, outcome) && pump.registers[OFFSET] == value;
  }

  // The same, by a gateway that has started with what was kept.
  static bool after_a_restart(std::shared_ptr<Store> kept, TriggeredOutcome outcome, uint32_t value) {
    Gateway again(std::move(kept));
    Pump pump{again, {{OFFSET, SET}}};
    return comes_to(again, pump, outcome, value);
  }
};

}  // namespace

TEST(last_what_its_client_has_set_is_restored) {
  Last l;
  l.sends(SET, 2 * S);
  CHECK(l.comes_to(TriggeredOutcome::RESTORED, FOUND));
}

TEST(last_a_change_that_was_never_sent_isnt_restored) {
  Last l;
  l.pump.registers[OFFSET] = SET;  // someone chose that very number
  CHECK(l.comes_to(TriggeredOutcome::NO_ANSWER, SET));
}

TEST(last_nor_what_someone_sets_once_it_has_been_restored) {
  Last l;
  l.sends(SET, 2 * S);
  l.sends(FOUND, 3 * S);
  l.pump.registers[OFFSET] = SET;
  CHECK(l.comes_to(TriggeredOutcome::NO_ANSWER, SET));
}

// The pump had taken the write, and its answer wasn't there yet.
TEST(last_nor_once_the_gateway_has_restored_it_and_lost_power_before_its_report) {
  Last l;
  l.sends(SET, 2 * S);
  l.pump.silent = true;
  l.g.control->tick(1000 * S);
  const QueuedRequest *read = l.g.engine.reply_for(0x20, 0x69, 1000 * S);
  CHECK(read != nullptr);
  if (read == nullptr)
    return;
  auto data = telegram(0x69, {});
  size_t len = read->data.size();
  data.insert(data.end(), read->data.begin(), read->data.end());
  l.pump.exchange(data, tgw::Exchange::Reply::QUEUED, len, 1000 * S, 1000 * S);
  l.pump.exchange(telegram(0x6A, {uint8_t(OFFSET), uint8_t(OFFSET >> 8), uint8_t(SET), uint8_t(SET >> 8), 0, 0}),
                  tgw::Exchange::Reply::NONE, 0, 1000 * S + 1000, 0);
  l.pump.cycle(1001 * S, {0x6B});
  CHECK(l.g.failsafe().counts(id(THERMAESTRO)) == std::make_pair(size_t(0), size_t(0)));  // no report yet
  CHECK(Last::after_a_restart(l.store, TriggeredOutcome::NO_ANSWER, SET));
}

TEST(last_nor_what_another_program_has_sent) {
  for (uint32_t value : {SET, ANOTHER}) {
    for (bool plain : {false, true}) {
      Last l;
      l.sends(SET, 2 * S);
      if (plain) {
        l.plain(value, 3 * S);
      } else {
        Client(l.g, B, 3 * S, {}, RIG).writes(OFFSET, value, 3 * S);
        l.pump.cycle(3 * S);
      }
      l.pump.registers[OFFSET] = SET;
      CHECK(l.comes_to(TriggeredOutcome::NO_ANSWER, SET));
    }
  }
}

TEST(last_another_session_of_the_same_client_is_the_same) {
  Last l;
  Client(l.g, B, 2 * S, {asking()}).writes(OFFSET, SET, 3 * S);
  l.pump.cycle(3 * S);
  CHECK(l.comes_to(TriggeredOutcome::RESTORED, FOUND));
}

TEST(last_it_is_remembered_through_a_loss_of_power) {
  Last l;
  l.sends(SET, 2 * S);
  CHECK(Last::after_a_restart(l.store, TriggeredOutcome::RESTORED, FOUND));
}

TEST(last_what_the_pump_refused_has_set_nothing) {
  Last l;
  l.pump.refuses = true;
  l.sends(SET, 2 * S);
  l.pump.refuses = false;
  l.pump.registers[OFFSET] = SET;
  CHECK(l.comes_to(TriggeredOutcome::NO_ANSWER, SET));
}

TEST(last_and_what_was_there_before_it_is_still_its_clients) {
  for (uint32_t value : {FOUND, ANOTHER}) {
    Last l;
    l.sends(SET, 2 * S);
    l.pump.refuses = true;
    l.sends(value, 3 * S);
    l.pump.refuses = false;
    CHECK(l.comes_to(TriggeredOutcome::RESTORED, FOUND));
  }
}

// Two that overlap, by plain programs: which one an answer is for is a guess.
TEST(last_a_refusal_of_one_of_two_writes_under_way_leaves_it_open_whose_it_is) {
  Last l;
  l.sends(SET, 2 * S);
  l.pump.silent = true;
  l.plain(ANOTHER, 3 * S);
  l.plain(ANOTHER + 1, 3 * S);
  l.pump.silent = false;
  for (uint64_t n : {1, 2})
    l.pump.exchange(telegram(0x6C, {0x00}), tgw::Exchange::Reply::NONE, 0, 3 * S + n, 0);
  l.pump.registers[OFFSET] = SET;
  CHECK(l.comes_to(TriggeredOutcome::NO_ANSWER, SET));
}

// Refused, but a plain program's write overlapped it, so that wasn't certain.
TEST(last_a_change_that_may_have_been_refused_isnt_taken_for_done) {
  for (uint8_t second : {0, 1}) {
    Last l;
    l.pump.silent = true;
    l.sends(SET, 2 * S);
    l.plain(ANOTHER, 2 * S);
    l.pump.silent = false;
    l.pump.exchange(telegram(0x6C, {0x00}), tgw::Exchange::Reply::NONE, 0, 2 * S + 1, 0);
    l.pump.exchange(telegram(0x6C, {second}), tgw::Exchange::Reply::NONE, 0, 2 * S + 2, 0);
    l.pump.registers[OFFSET] = SET;
    CHECK(l.comes_to(TriggeredOutcome::NO_ANSWER, SET));
  }
}

// Both are to be triggered, and the pump is asked of the other one first.
TEST(last_what_passes_while_an_entry_waits_its_turn_counts) {
  Gateway g;
  Client client(g, A, 0, {asking(), lasting()});
  Pump pump{g, {{47376, SET}}};
  client.changes(arm(0, 47376), 1 * S);
  client.changes(arm(1), 1 * S);
  g.control->tick(1000 * S);
  g.engine.submit_plain(0x20, 0x6B, write_request(OFFSET, ANOTHER), 1000 * S);
  pump.cycle(1000 * S, {0x6B});
  pump.registers[OFFSET] = SET;
  pump.run(1001 * S, 1020 * S);
  auto reports = g.failsafe().reports(id(THERMAESTRO), 1021 * S);
  CHECK(reports.size() == 2 && is_triggered(reports[0], 0, TriggeredOutcome::RESTORED) &&
        is_triggered(reports[1], 1, TriggeredOutcome::NO_ANSWER));
  CHECK(pump.registers[OFFSET] == SET);
}

TEST(last_an_entry_armed_again_for_the_same_number_keeps_what_it_knows) {
  Last l;
  l.sends(SET, 2 * S);
  l.client.send(arm(), 3 * S);
  l.client.send(arm(0, OFFSET, SET, ANOTHER), 4 * S);
  written(l.g, A, 4 * S);
  CHECK(l.comes_to(TriggeredOutcome::RESTORED, ANOTHER));
}

TEST(last_armed_for_another_number_it_knows_nothing) {
  Last l;
  l.sends(SET, 2 * S);
  l.client.send(arm(0, OFFSET, ANOTHER), 3 * S);
  written(l.g, A, 3 * S);
  l.pump.registers[OFFSET] = ANOTHER;
  CHECK(l.comes_to(TriggeredOutcome::NO_ANSWER, ANOTHER));
}

TEST(last_of_two_entries_only_the_one_written_last_is_restored) {
  Last l;
  l.client.send(arm(1, OFFSET, ANOTHER), 1 * S);
  written(l.g, A, 1 * S);
  l.sends(SET, 2 * S);
  l.sends(ANOTHER, 3 * S);
  l.pump.run(1000 * S, 1020 * S);
  auto reports = l.g.failsafe().reports(id(THERMAESTRO), 1021 * S);
  CHECK(reports.size() == 2 && is_triggered(reports[0], 0, TriggeredOutcome::SKIPPED) &&
        is_triggered(reports[1], 1, TriggeredOutcome::RESTORED));
  CHECK(l.pump.registers[OFFSET] == FOUND);
}

TEST(last_a_write_to_the_register_beside_it_says_nothing_of_it) {
  Last l;
  l.sends(SET, 2 * S);
  l.sends(ANOTHER, 3 * S, OFFSET + 1);
  l.sends(ANOTHER, 4 * S, OFFSET - 1);
  CHECK(l.comes_to(TriggeredOutcome::RESTORED, FOUND));
}

// An ARM that can't be kept brings back the entry before it, with what was learned meanwhile.
TEST(last_an_entry_that_comes_back_knows_what_passed_meanwhile) {
  for (bool restored : {false, true}) {
    Last l;
    l.sends(SET, 2 * S);
    written(l.g, A, 2 * S);
    l.client.send(arm(0, OFFSET, ANOTHER), 3 * S);
    if (restored)
      l.sends(FOUND, 3 * S);
    CHECK(is_answer(written(l.g, A, 3 * S + 10, false), ArmResult::REFUSED, ArmRefusal::NOT_STORED));
    l.pump.registers[OFFSET] = SET;
    CHECK(restored ? l.comes_to(TriggeredOutcome::NO_ANSWER, SET) : l.comes_to(TriggeredOutcome::RESTORED, FOUND));
  }
}

TEST(last_what_couldnt_be_kept_of_it_is_kept_soon) {
  Last l;
  auto before = l.store->saved;
  l.sends(SET, 2 * S);
  written(l.g, A, 2 * S, false);
  l.store->saved = before;
  l.g.control->tick(2 * S + tgw::Failsafe::SAVE_AGAIN_US);
  CHECK(Last::after_a_restart(l.store, TriggeredOutcome::RESTORED, FOUND));
}

// A register no entry is for, or the same again: the flash isn't worn for that.
TEST(last_nothing_is_kept_for_a_write_that_says_nothing_new) {
  Last l;
  l.sends(SET, 2 * S);
  l.store->saved.reset();
  l.sends(SET, 3 * S);
  l.sends(ANOTHER, 4 * S, 47376);
  CHECK(!l.store->saved);
}

// A gateway that kept its entries before there was this: it can't know, so it asks.
TEST(last_what_was_kept_before_doesnt_say_it) {
  Last l;
  l.sends(SET, 2 * S);
  CHECK(l.store->saved && l.store->saved->clients[0].armed[0].wrote == 1);
  l.store->saved->clients[0].armed[0].wrote = 0;
  CHECK(Last::after_a_restart(l.store, TriggeredOutcome::NO_ANSWER, SET));
}

// Its session ends while the pump is being handed its write: whose it was isn't known then, and it
// isn't taken for another session's that is given the same place in memory.
TEST(last_a_write_whose_session_ends_as_it_goes_out_is_nobodys) {
  Last l;
  l.client.writes(OFFSET, SET, 2 * S);
  const QueuedRequest *queued = l.g.engine.reply_for(0x20, 0x6B, 2 * S);
  CHECK(queued != nullptr);
  if (queued == nullptr)
    return;
  auto data = telegram(0x6B, {});
  size_t len = queued->data.size();
  data.insert(data.end(), queued->data.begin(), queued->data.end());
  l.client.send(simple(MessageType::BYE), 2 * S);
  std::vector<const void *> owners;
  auto told = l.g.engine.on_write;
  l.g.engine.on_write = [&](const tgw::Passed &write) {
    owners.push_back(write.client);
    told(write);
  };
  l.pump.exchange(data, tgw::Exchange::Reply::QUEUED, len, 2 * S, 2 * S);
  CHECK(owners == std::vector<const void *>{nullptr});
}

// --- What may not be stored isn't confirmed ------------------------------------------------------------
//
// A save that failed may have been written all the same, or in the end not; and what can't be read
// isn't nothing.

namespace {

// What a gateway goes by that starts with this: its timeout, and how many entries and reports. None:
// it holds nothing for the client.
std::vector<size_t> goes_by(const std::optional<tgw::FailsafeSaved> &disk) {
  auto store = std::make_shared<Store>();
  store->saved = disk;
  Gateway g(store);
  auto found = g.failsafe().clients().find(id(THERMAESTRO));
  if (found == g.failsafe().clients().end() || !found->second.holds())
    return {};
  return {size_t(found->second.failsafe_us / S), found->second.armed.size(), found->second.triggered.size()};
}

int granted(const Client &client) {
  auto option = failsafe_option(client.welcome);
  return option.size() < 2 ? -1 : option[0] | (option[1] << 8);
}

tgw::Message read_of(uint16_t reg = OFFSET) {
  tgw::Message m;
  m.type = MessageType::REQUEST;
  m.id = 60;
  m.address = 0x20;
  m.token = 0x69;
  m.request_flags = tgw::request_flag::EXPECT_ANSWER;
  m.frame = read_request(reg);
  return m;
}

}  // namespace

TEST(stored_a_timeout_that_may_not_be_stored_isnt_confirmed) {
  for (uint16_t first : {7200, 300}) {
    uint16_t then = 7500 - first;
    for (bool is_there : {false, true}) {
      auto store = std::make_shared<Store>();
      Gateway g(store);
      Client(g, A, 0, {asking(first)}).changes(arm(), 1 * S);
      written(g, A, 1 * S);
      auto before = store->saved;
      Client said(g, A, 2 * S, {asking(then)}, THERMAESTRO, false);
      if (!is_there)
        store->saved = before;
      CHECK(granted(said) == -1 || size_t(granted(said)) == goes_by(store->saved)[0]);
      // Asking for the one before doesn't make it so either.
      Client same(g, A, 3 * S, {asking(first)}, THERMAESTRO, false);
      if (!is_there)
        store->saved = before;
      CHECK(granted(same) == -1);
      CHECK(granted(Client(g, A, 4 * S, {asking(first)})) == first);
      CHECK((goes_by(store->saved) == std::vector<size_t>{first, 1, 0}));
    }
  }
}

TEST(stored_nor_is_how_many_it_has) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client client(g, A, 0, {asking()});
  client.send(arm(), 1 * S);
  CHECK(is_answer(written(g, A, 1 * S, false), ArmResult::REFUSED, ArmRefusal::NOT_STORED));
  CHECK(granted(Client(g, B, 2 * S, {asking()}, THERMAESTRO, false)) == -1);  // 0 here, and 1 there
  Client again(g, B, 3 * S, {asking()});
  CHECK((told(again) == std::vector<size_t>{0, 0, 0}));
  CHECK(goes_by(store->saved).empty());
}

TEST(stored_a_client_with_no_timeout_confirmed_still_keeps_its_entries_from_triggering) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client(g, A, 0, {asking(300)}).changes(arm(), 1 * S);
  written(g, A, 1 * S);
  Client client(g, A, 2 * S, {asking(7200)}, THERMAESTRO, false);
  CHECK(granted(client) == -1);
  Pump pump{g, {{OFFSET, SET}}};
  for (uint64_t t = 3; t < 1000; t += 10) {
    client.send(simple(MessageType::KEEPALIVE, 0, t), t * S);
    pump.run(t * S, t * S);
    written(g, A, t * S, false);
  }
  CHECK(pump.writes.empty());
}

// What it goes by is what was confirmed last, not what couldn't be.
TEST(stored_the_timeout_before_stands_where_another_couldnt_be) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client(g, A, 0, {asking(300)}).changes(arm(), 1 * S);
  written(g, A, 1 * S);
  Client client(g, A, 2 * S, {asking(7200)}, THERMAESTRO, false);
  Pump pump{g, {{OFFSET, SET}}};
  pump.run(303 * S, 310 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
}

TEST(stored_an_acknowledgment_of_none_waits_too_where_that_isnt_known) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client client(g, A, 0, {asking()});
  client.send(arm(), 1 * S);
  written(g, A, 1 * S, false);
  CHECK(client.send(simple(MessageType::ACK_TRIGGERED, 0, 21), 2 * S).empty());
  CHECK(is_answer(written(g, A, 2 * S), ArmResult::DISARMED));
  CHECK(is_answer(client.send(simple(MessageType::ACK_TRIGGERED, 0, 22), 3 * S), ArmResult::DISARMED));
}

TEST(stored_once_it_is_the_client_is_to_ask_again) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client(g, A, 0, {asking(300)}).changes(arm(), 1 * S);
  written(g, A, 1 * S);
  Client client(g, A, 2 * S, {asking(7200)}, THERMAESTRO, false);
  g.control->tick(3 * S);
  CHECK(client.send(simple(MessageType::KEEPALIVE, 0, 2), 4 * S).empty());
  g.control->tick(2 * S + 10 + tgw::Failsafe::SAVE_AGAIN_US);
  written(g, A, 13 * S);
  g.control->tick(14 * S);
  auto replies = client.send(simple(MessageType::KEEPALIVE, 0, 3), 20 * S);
  CHECK(replies.size() == 1 && replies[0].type == MessageType::ERROR);
  CHECK(granted(Client(g, A, 21 * S, {asking(7200)})) == 7200);
}

TEST(stored_a_disarm_isnt_confirmed_where_what_is_stored_couldnt_be_read) {
  auto store = std::make_shared<Store>();
  {
    Gateway g(store);
    Client(g, A, 0, {asking()}).changes(arm(), 1 * S);
    written(g, A, 1 * S);
  }
  auto before = goes_by(store->saved);
  CHECK((before == std::vector<size_t>{900, 1, 0}));
  store->unreadable = true;
  Gateway g(store);
  Client client(g, A, 0, {asking()});
  CHECK(granted(client) == -1);
  CHECK(!(opt(client.welcome, Tag::FEATURES) & tgw::feature::CONFIRMED_IS_STORED));
  for (const auto &ask : {simple(MessageType::DISARM, 0, 20), simple(MessageType::ACK_TRIGGERED, 0, 21), arm()}) {
    auto answers = kept_answer(g, client, ask, 1 * S);
    CHECK(answers.size() == 1 && answers[0].result == static_cast<uint8_t>(ArmResult::REFUSED));
  }
  g.control->tick(5 * S);
  g.control->shutdown(6 * S);
  CHECK(goes_by(store->saved) == before);  // nor is it written over
}

TEST(stored_it_is_read_again_until_it_can_be) {
  auto store = std::make_shared<Store>();
  {
    Gateway g(store);
    Client(g, A, 0, {asking(300)}).changes(arm(), 1 * S);
    written(g, A, 1 * S);
  }
  store->unreadable = true;
  Gateway g(store);
  Client early(g, A, 0, {asking(300)});
  g.control->tick(5 * S);
  CHECK(armed_numbers(g).empty());
  store->unreadable = false;
  g.control->tick(tgw::Failsafe::SAVE_AGAIN_US);
  CHECK(armed_numbers(g) == std::set<uint8_t>{0});
  auto replies = early.send(simple(MessageType::KEEPALIVE, 0, 2), 11 * S);
  CHECK(replies.size() == 1 && replies[0].type == MessageType::ERROR);
  CHECK((told(Client(g, A, 12 * S, {asking(300)})) == std::vector<size_t>{1, 0, 0}));
  Pump pump{g, {{OFFSET, SET}}};
  pump.run(312 * S, 320 * S);
  CHECK((pump.writes == Writes{{OFFSET, FOUND}}));
}

TEST(stored_what_makes_no_sense_is_lost_and_nothing_is_confirmed_before_it_is_written_over) {
  auto store = std::make_shared<Store>();
  store->saved.emplace();
  std::memset(&*store->saved, 0x5A, sizeof(tgw::FailsafeSaved));
  Gateway g(store);
  CHECK(granted(Client(g, A, 0, {asking()}, THERMAESTRO, false)) == -1);
  CHECK((told(Client(g, A, 1 * S, {asking()})) == std::vector<size_t>{0, 0, 0}));
  CHECK(store->saved && store->saved->magic == tgw::FailsafeSaved::MAGIC);
}

// Every two things in a row, after an entry was armed: each as it goes well, or as its save fails
// and is there all the same, or isn't.
TEST(stored_in_no_order_is_what_was_confirmed_undone) {
  enum How { WELL, THERE, NOT_THERE };
  struct Way {
    int what;
    How how;
  };
  // 0, 1: arms an entry; 2: disarms 0; 3: acknowledges 0; 4, 5: asks for a timeout; 6: it is restored;
  // 7: ten seconds pass; 8: loses power; 9: and can't read it.
  std::vector<Way> ways;
  for (int what = 0; what < 8; what++) {
    for (How how : {WELL, THERE, NOT_THERE})
      ways.push_back({what, how});
  }
  ways.push_back({8, WELL});
  ways.push_back({9, WELL});
  size_t undone = 0, tried = 0;
  std::string first;  // the first order in which it was
  for (const auto &one : ways) {
    for (const auto &two : ways) {
      for (const auto &three : ways) {
        auto store = std::make_shared<Store>();
        auto g = std::make_unique<Gateway>(store);
        uint64_t now = 0;
        std::vector<std::optional<tgw::FailsafeSaved>> disks{std::nullopt};
        int timeout = -1;
        std::map<uint8_t, bool> armed, reported;
        std::unique_ptr<Client> client;
        auto comes = [&](uint16_t seconds, bool ok) {
          client = std::make_unique<Client>(*g, A, now, std::vector<tgw::Option>{asking(seconds), lasting()},
                                            THERMAESTRO, ok);
          timeout = granted(*client);
        };
        comes(300, true);
        for (const auto &way : {Way{0, WELL}, one, two, three}) {
          now += S;
          auto before = store->saved;
          bool ok = way.how == WELL;
          if (way.what < 4) {
            uint8_t entry = way.what == 1 ? 1 : 0;
            auto type = way.what == 2 ? MessageType::DISARM : MessageType::ACK_TRIGGERED;
            auto answers =
                kept_answer(*g, *client, way.what < 2 ? arm(entry, OFFSET + entry) : simple(type, 0, 20), now, ok);
            auto &says = way.what == 3 ? reported : armed;
            says.erase(entry);
            if (is_answer(answers, way.what < 2 ? ArmResult::ARMED : ArmResult::DISARMED))
              says[entry] = way.what < 2;
          } else if (way.what < 6) {
            comes(way.what == 4 ? 300 : 7200, ok);
          } else if (way.what == 6) {
            now += 7300 * S;
            Pump(*g, {}).run(now, now + 3 * S);
            written(*g, A, now + 3 * S, ok);
            armed.clear();  // they go by themselves then, and it is told so later
            reported.clear();
            now += 4 * S;
          } else if (way.what == 7) {
            now += tgw::Failsafe::SAVE_AGAIN_US;
            g->control->tick(now);
            written(*g, A, now, ok);
          } else {
            store->saved = disks.front();  // the oldest it may have
            before = store->saved;
            disks = {store->saved};
            store->unreadable = way.what == 9;
            g = std::make_unique<Gateway>(store);
            store->unreadable = false;
            now = 0;
            timeout = -1;
          }
          if (way.how == NOT_THERE)
            store->saved = before;
          if (way.how == WELL && way.what != 9)
            disks = {store->saved};
          else
            disks.push_back(store->saved);
          for (const auto &disk : disks) {
            auto there = std::make_shared<Store>();
            there->saved = disk;
            Gateway after(there);
            auto numbers = armed_numbers(after);
            auto found = after.failsafe().clients().find(id(THERMAESTRO));
            bool holds = found != after.failsafe().clients().end();
            for (const auto &[entry, is] : armed)
              undone += (numbers.count(entry) != 0) != is;
            for (const auto &[entry, is] : reported)
              undone += (holds && found->second.triggered.count(entry) != 0) != is;
            auto by = goes_by(disk);
            undone += !by.empty() && timeout != -1 && by[0] != size_t(timeout);
            tried++;
          }
          if (undone != 0 && first.empty()) {
            for (const auto &w : {one, two, three})
              first += " " + std::to_string(w.what) + "/" + std::to_string(w.how);
            first += ", at " + std::to_string(way.what) + "/" + std::to_string(way.how);
          }
          if (way.what >= 6)
            comes(300, true);  // it may have to ask again
          if (way.what >= 6)
            disks = {store->saved};
        }
      }
    }
  }
  CHECK(tried > 10000);
  CHECK_MSG(undone == 0, first);
}

// --- What the pump says a register holds ---------------------------------------------------------------

namespace {

struct Seen : Last {
  void reads(uint64_t at_us, uint16_t reg = OFFSET) {
    client.send(read_of(reg), at_us);
    pump.cycle(at_us);
  }

  void pump_says(uint8_t command, const std::vector<uint8_t> &payload, uint64_t at_us) {
    pump.exchange(telegram(command, payload), tgw::Exchange::Reply::NONE, 0, at_us, 0);
  }

  void answers(uint16_t value, uint64_t at_us) {
    pump_says(0x6A, {uint8_t(OFFSET), uint8_t(OFFSET >> 8), uint8_t(value), uint8_t(value >> 8), 0, 0}, at_us);
  }

  void pushes(uint16_t value, uint64_t at_us, uint16_t reg = OFFSET) {
    pump_says(
        0x68,
        {0x44, 0x9C, 17, 0, uint8_t(reg), uint8_t(reg >> 8), uint8_t(value), uint8_t(value >> 8), 0xFF, 0xFF, 0, 0},
        at_us);
  }

  // The pump accepts the change, and doesn't do it.
  void not_kept() {
    sends(SET, 2 * S);
    pump.registers[OFFSET] = FOUND;
  }
};

}  // namespace

TEST(seen_what_was_read_as_another_value_isnt_restored_later) {
  for (int who : {0, 1, 2}) {
    Seen s;
    s.not_kept();
    if (who == 0) {
      s.reads(5 * S);
    } else if (who == 1) {
      Client(s.g, B, 4 * S, {}, RIG).send(read_of(), 5 * S);
      s.pump.cycle(5 * S);
    } else {
      s.g.engine.submit_plain(0x20, 0x69, read_request(OFFSET), 5 * S);
      s.pump.cycle(5 * S);
    }
    s.pump.registers[OFFSET] = SET;  // at the display
    CHECK(s.comes_to(TriggeredOutcome::NO_ANSWER, SET));
  }
}

TEST(seen_nor_what_the_pump_said_so_by_itself) {
  Seen s;
  s.not_kept();
  s.pushes(FOUND, 10 * S);
  s.pump.registers[OFFSET] = SET;
  CHECK(s.comes_to(TriggeredOutcome::NO_ANSWER, SET));
}

TEST(seen_read_as_its_own_it_is_restored) {
  Seen s;
  s.sends(SET, 2 * S);
  s.reads(5 * S);
  s.pushes(SET, 9 * S);
  CHECK(s.comes_to(TriggeredOutcome::RESTORED, FOUND));
}

TEST(seen_its_own_written_again_after_that_is_restored) {
  Seen s;
  s.not_kept();
  s.reads(5 * S);
  s.sends(SET, 7 * S);
  CHECK(s.comes_to(TriggeredOutcome::RESTORED, FOUND));
}

TEST(seen_what_another_register_holds_says_nothing_of_it) {
  for (int beside : {-1, 1}) {
    Seen s;
    s.sends(SET, 2 * S);
    s.reads(5 * S, OFFSET + beside);
    s.pushes(ANOTHER, 9 * S, OFFSET + beside);
    CHECK(s.comes_to(TriggeredOutcome::RESTORED, FOUND));
  }
}

TEST(seen_a_reading_asked_for_before_the_change_was_answered_says_nothing_of_it) {
  Seen s;
  s.client.send(read_of(), 2 * S);
  s.client.writes(OFFSET, SET, 2 * S);
  s.pump.silent = true;
  s.pump.cycle(2 * S);
  s.pump.silent = false;
  s.pump_says(0x6C, {1}, 3 * S);
  s.answers(FOUND, 4 * S);
  s.pump.registers[OFFSET] = SET;
  CHECK(s.comes_to(TriggeredOutcome::RESTORED, FOUND));
}

TEST(seen_nor_one_while_its_change_is_under_way) {
  Seen s;
  s.pump.silent = true;
  s.sends(SET, 2 * S);
  s.reads(3 * S);
  s.pump.silent = false;
  s.answers(FOUND, 4 * S);
  s.pushes(FOUND, 4 * S);
  s.pump_says(0x6C, {1}, 5 * S);
  s.pump.registers[OFFSET] = SET;
  CHECK(s.comes_to(TriggeredOutcome::RESTORED, FOUND));
}

TEST(seen_nor_what_the_pump_pushes_right_after_it_or_after_the_gateway_started) {
  Seen s;
  s.sends(SET, 2 * S);
  s.pushes(FOUND, 2 * S + 500000);
  CHECK(s.comes_to(TriggeredOutcome::RESTORED, FOUND));
  Seen t;
  t.sends(SET, 2 * S);
  Gateway again(t.store, true, 50 * S);
  Pump pump{again, {{OFFSET, SET}}};
  pump.exchange(telegram(0x68, {uint8_t(OFFSET), uint8_t(OFFSET >> 8), uint8_t(FOUND), uint8_t(FOUND >> 8)}),
                tgw::Exchange::Reply::NONE, 0, 51 * S, 0);
  CHECK(Last::comes_to(again, pump, TriggeredOutcome::RESTORED, FOUND));
}

TEST(seen_nor_an_answer_nobody_waits_for) {
  Seen s;
  s.sends(SET, 2 * S);
  s.answers(FOUND, 9 * S);
  CHECK(s.comes_to(TriggeredOutcome::RESTORED, FOUND));
}

TEST(seen_what_was_read_during_a_change_that_is_refused_counts_for_the_one_before) {
  Seen s;
  s.not_kept();
  s.pump.silent = true;
  s.sends(ANOTHER, 5 * S);
  s.reads(6 * S);
  s.pump.silent = false;
  s.answers(FOUND, 7 * S);
  s.pump_says(0x6C, {0}, 8 * S);
  s.pump.registers[OFFSET] = SET;
  CHECK(s.comes_to(TriggeredOutcome::NO_ANSWER, SET));
}

// So whoever knows that it was read as another value has a gateway that knows it too.
TEST(seen_nobody_is_told_of_it_before_it_is_stored) {
  for (bool ok : {true, false}) {
    Seen s;
    s.not_kept();
    written(s.g, A, 3 * S);
    s.pump.sent.clear();
    s.reads(5 * S);
    // Its request's fate as it was taken, and then nothing until it is stored.
    for (const auto &m : decoded_to(s.pump.sent, A))
      CHECK(m.type == MessageType::FATE);
    auto later = written(s.g, A, 5 * S + 2000, ok);
    CHECK(later.size() == 1 && later[0].type == MessageType::ANSWER);
    auto after = s.client.send(simple(MessageType::DISARM, 5, 30), 6 * S);
    CHECK(after.size() == size_t(ok ? 1 : 0));  // and what follows isn't held up
    if (ok)
      CHECK(Last::after_a_restart(s.store, TriggeredOutcome::NO_ANSWER, SET));
  }
}

TEST(seen_what_waits_for_it_isnt_lost_as_the_gateway_stops) {
  Seen s;
  s.not_kept();
  written(s.g, A, 3 * S);
  s.reads(5 * S);
  auto last = decoded_to(s.g.control->shutdown(6 * S), A);
  CHECK(last.size() == 1 && last[0].type == MessageType::ANSWER);
}

TEST(seen_an_entry_that_comes_back_knows_it_too) {
  Seen s;
  s.not_kept();
  written(s.g, A, 2 * S);
  s.client.send(arm(0, OFFSET, ANOTHER), 3 * S);
  s.reads(4 * S);
  written(s.g, A, 5 * S, false);
  s.pump.registers[OFFSET] = SET;
  CHECK(s.comes_to(TriggeredOutcome::NO_ANSWER, SET));
}

// Of one byte: sign-extended or not, a negative one is the same.
TEST(seen_a_byte_is_the_same_however_the_pump_gives_it) {
  for (uint16_t given : {0x00FE, 0xFFFE, 0x00FC}) {
    Gateway g(std::make_shared<Store>());
    Client client(g, A, 0, {asking(), lasting()});
    auto one = arm();
    one.width = 1;
    CHECK(is_answer(kept_answer(g, client, one, 1 * S), ArmResult::ARMED));
    Pump pump{g, {{OFFSET, FOUND}}};
    client.writes(OFFSET, SET, 2 * S);
    pump.cycle(2 * S);
    pump.registers[OFFSET] = given;
    client.send(read_of(), 5 * S);
    pump.cycle(5 * S);
    bool its = given != 0x00FC;
    if (!its)
      pump.registers[OFFSET] = SET;
    CHECK(Last::comes_to(g, pump, its ? TriggeredOutcome::RESTORED : TriggeredOutcome::NO_ANSWER, its ? FOUND : SET));
  }
}

// --- What is learned while a restoration waits -------------------------------------------------------
//
// It rests on what is known until the pump is handed its write: whatever ends that ends it too.

namespace {

// It was read as the client left it, and the write waits for the pump to ask for it.
struct Waiting : Restoring {
  static constexpr uint64_t AT = 303 * S;
  Client other{g, B, 302 * S, {lasting()}, RIG};

  explicit Waiting(bool queued = true) {
    if (!queued)
      return;
    pump.cycle(AT, {0x69});
    CHECK((g.engine.depths()[{0x20, 0x6B}] == 1));
  }

  void pushes(uint32_t value, uint64_t at_us, uint16_t reg = OFFSET) {
    says(0x68, {0x44, 0x9C, 17, 0, uint8_t(reg), uint8_t(reg >> 8), uint8_t(value), uint8_t(value >> 8)}, at_us);
  }

  // The pump says what the register holds: by itself, or asked by another, or by a plain program.
  void states(int route, uint64_t at_us) {
    if (route == 0) {
      pushes(pump.registers[OFFSET], at_us);
      return;
    }
    if (route == 1)
      other.send(read_of(), at_us);
    else
      g.engine.submit_plain(0x20, 0x69, read_request(OFFSET), at_us);
    pump.cycle(at_us, {0x69});
  }

  bool came_to(TriggeredOutcome outcome, uint32_t read) {
    auto reports = g.failsafe().reports(id(THERMAESTRO), 400 * S);
    return reports.size() == 1 && is_triggered(reports[0], 0, outcome) && reports[0].read == read;
  }
};

}  // namespace

TEST(withdrawn_once_the_pump_says_another_value) {
  for (int route : {0, 1, 2}) {
    for (uint64_t wait : {uint64_t(1), uint64_t(100000), 4 * S}) {
      Waiting w;
      w.pump.registers[OFFSET] = ANOTHER;
      w.states(route, w.AT + wait);
      w.pump.cycle(w.AT + wait + 1001, {0x6B});
      CHECK(w.pump.writes.empty());
      w.pump.run(w.AT + 5 * S, w.AT + 70 * S);
      CHECK(w.pump.writes.empty() && w.pump.registers[OFFSET] == ANOTHER);
      CHECK(w.came_to(TriggeredOutcome::SKIPPED, ANOTHER));
    }
  }
}

TEST(withdrawn_also_where_the_clients_number_is_there_again_by_then) {
  for (int route : {0, 1, 2}) {
    Waiting w;
    w.pump.registers[OFFSET] = ANOTHER;
    w.states(route, w.AT + S);
    w.pump.registers[OFFSET] = SET;
    w.pump.run(w.AT + 2 * S, w.AT + 70 * S);
    CHECK(w.pump.writes.empty());
    CHECK(w.came_to(TriggeredOutcome::NO_ANSWER, 0));
  }
}

TEST(withdrawn_nor_is_it_sent_where_that_was_said_while_it_was_being_read) {
  Waiting w(false);
  w.takes(0x69, w.AT);
  w.pump.registers[OFFSET] = ANOTHER;
  w.states(0, w.AT + 100000);
  w.says(0x6A, w.still_set(), w.AT + 200000);
  w.pump.registers[OFFSET] = SET;
  w.pump.run(w.AT + S, w.AT + 70 * S);
  CHECK(w.pump.writes.empty());
}

TEST(withdrawn_isnt_what_the_pump_agrees_with) {
  for (int route : {0, 1, 2}) {
    Waiting w;
    w.states(route, w.AT + S);
    w.pump.cycle(w.AT + 2 * S, {0x6B});
    CHECK((w.pump.writes == Writes{{OFFSET, FOUND}}));
  }
  Waiting w;
  w.pushes(ANOTHER, w.AT + S, OFFSET + 1);  // nor what it says of the one beside it
  w.pump.cycle(w.AT + 2 * S, {0x6B});
  CHECK((w.pump.writes == Writes{{OFFSET, FOUND}}));
}

TEST(withdrawn_isnt_one_the_pump_has_taken) {
  Waiting w;
  w.takes(0x6B, w.AT + S);
  w.pushes(ANOTHER, w.AT + S + 1);
  w.says(0x6C, {1}, w.AT + S + 2);
  w.pump.run(w.AT + 2 * S, w.AT + 70 * S);
  CHECK(w.pump.writes.empty());  // not once more
  CHECK(w.came_to(TriggeredOutcome::RESTORED, SET));
}

// A write it refused has set nothing: what it says right after that is no older for it.
TEST(withdrawn_what_the_pump_said_after_the_change_counts_whatever_it_refused_since) {
  Waiting w(false);
  w.pump.registers[OFFSET] = ANOTHER;
  w.pump.refuses = true;
  w.other.writes(OFFSET, 7, w.AT);
  w.pump.cycle(w.AT, {0x6B});
  w.pump.refuses = false;
  w.pushes(ANOTHER, w.AT + S);
  w.pump.registers[OFFSET] = SET;
  w.pump.run(w.AT + 2 * S, w.AT + 70 * S);
  CHECK(w.pump.writes.empty());
  CHECK(w.came_to(TriggeredOutcome::NO_ANSWER, 0));
}

// --- What is learned until what was kept can be read ---------------------------------------------------

namespace {

std::shared_ptr<Store> kept_entry(uint8_t width = 2) {
  auto store = std::make_shared<Store>();
  Gateway g(store);
  Client client(g, A, 0, {asking(300)});
  auto msg = arm();
  msg.width = width;
  client.send(msg, 1 * S);
  written(g, A, 1 * S);
  client.writes(OFFSET, SET, 1 * S);
  taken(g, 1 * S);
  written(g, A, 1 * S);
  return store;
}

// A gateway that has started, and can't read what it had for now.
struct Unread {
  std::shared_ptr<Store> store;
  std::unique_ptr<Gateway> g;
  Pump pump;
  Client other;

  explicit Unread(uint8_t width = 2)
      : store(kept_entry(width)),
        g((store->unreadable = true, std::make_unique<Gateway>(store))),
        pump{*g, {{OFFSET, SET}}},
        other(*g, B, 1 * S, {lasting()}, RIG) {}

  void pushes(uint32_t value, uint64_t at_us) {
    pump.exchange(
        telegram(0x68, {0x44, 0x9C, 17, 0, uint8_t(OFFSET), uint8_t(OFFSET >> 8), uint8_t(value), uint8_t(value >> 8)}),
        tgw::Exchange::Reply::NONE, 0, at_us, 0);
  }

  void reads(uint32_t value, uint64_t at_us) {
    pump.registers[OFFSET] = value;
    other.send(read_of(), at_us);
    pump.cycle(at_us, {0x69});
  }

  void readable(uint64_t at_us) {
    store->unreadable = false;
    g->control->tick(at_us);
    CHECK(armed_numbers(*g) == std::set<uint8_t>{0});
  }

  bool restores() {
    pump.writes.clear();
    pump.registers[OFFSET] = SET;
    pump.run(400 * S, 420 * S);
    bool wrote = pump.writes == Writes{{OFFSET, FOUND}};
    CHECK(wrote || pump.writes.empty());
    auto reports = g->failsafe().reports(id(THERMAESTRO), 421 * S);
    CHECK(reports.size() == 1 &&
          is_triggered(reports[0], 0, wrote ? TriggeredOutcome::RESTORED : TriggeredOutcome::NO_ANSWER));
    return wrote;
  }
};

}  // namespace

TEST(unread_what_the_pump_said_meanwhile_counts_once_it_can_be_read) {
  for (uint8_t width : {1, 2}) {
    for (bool pushed : {false, true}) {
      using Values = std::vector<uint32_t>;
      for (const Values &values : {Values{ANOTHER}, Values{ANOTHER, SET}, Values{SET, ANOTHER}, Values{SET, SET},
                                   Values{SET, ANOTHER, SET}, Values{}}) {
        Unread u(width);
        uint64_t at = 3 * S;
        for (uint32_t value : values) {
          if (pushed)
            u.pushes(value, at);
          else
            u.reads(value, at);
          at += S;
        }
        u.readable(10 * S);
        bool other = std::count(values.begin(), values.end(), ANOTHER) != 0;
        CHECK(u.restores() == !other);
      }
    }
  }
}

TEST(unread_and_what_was_written_meanwhile) {
  for (uint32_t value : {SET, ANOTHER}) {
    for (int answer : {0, 1, 2}) {  // accepted, refused, none
      Unread u;
      u.pump.refuses = answer == 1;
      u.pump.silent = answer == 2;
      u.other.writes(OFFSET, value, 3 * S);
      u.pump.cycle(3 * S, {0x6B});
      u.pump.refuses = u.pump.silent = false;
      u.readable(10 * S);
      CHECK(u.restores() == (answer == 1));
    }
  }
}

TEST(unread_a_write_not_answered_yet_as_it_can_be_read) {
  for (bool refused : {false, true}) {
    Unread u;
    u.pump.silent = true;
    u.other.writes(OFFSET, SET, 9 * S);
    u.pump.cycle(9 * S, {0x6B});
    u.pump.silent = false;
    u.readable(10 * S);
    u.pump.exchange(telegram(0x6C, {uint8_t(refused ? 0 : 1)}), tgw::Exchange::Reply::NONE, 0, 11 * S, 0);
    CHECK(u.restores() == refused);
  }
}

// Right after the start, the pump may say what it looked at before that.
TEST(unread_nothing_from_before_the_start_counts) {
  Unread u;
  u.pushes(FOUND, 1 * S);
  u.readable(10 * S);
  CHECK(u.restores());
}

// So a loss of power right after that doesn't bring it back.
TEST(unread_what_was_learned_is_kept_at_once) {
  Unread u;
  u.reads(ANOTHER, 3 * S);
  u.readable(10 * S);
  CHECK(u.store->saved && u.store->saved->clients[0].armed[0].wrote == 0);
}

// It is read again every 10 seconds, whatever is asked meanwhile.
TEST(unread_no_request_puts_off_reading_it_again) {
  for (int what : {0, 1, 2}) {
    for (uint64_t every : {1, 7, 9}) {
      auto store = kept_entry();
      store->unreadable = true;
      Gateway g(store);
      Client client(g, A, 0, {asking(300)});
      store->unreadable = false;
      uint64_t next = every;
      for (uint64_t t = 1; t <= 12; t++) {
        if (t == next) {
          next += every;
          if (what == 0)
            Client(g, A, t * S, {asking(300)});
          else
            client.send(simple(what == 1 ? MessageType::DISARM : MessageType::ACK_TRIGGERED, 3, 20 + t), t * S);
        }
        g.control->tick(t * S);
        written(g, A, t * S);
        if (t == 10)
          CHECK(armed_numbers(g) == std::set<uint8_t>{0});
      }
    }
  }
}

// More than there is room to note: nothing is taken for a client's then.
TEST(unread_past_what_it_can_note_nothing_is_restored) {
  for (size_t registers : {tgw::Failsafe::MEANWHILE, tgw::Failsafe::MEANWHILE + 1}) {
    Unread u;
    for (size_t n = 0; n < registers; n++) {
      uint16_t reg = 1000 + n;
      u.pump.exchange(telegram(0x68, {uint8_t(reg), uint8_t(reg >> 8), 1, 0}), tgw::Exchange::Reply::NONE, 0, 5 * S, 0);
    }
    u.readable(10 * S);
    CHECK(u.restores() == (registers == tgw::Failsafe::MEANWHILE));
  }
}

// --- A block its client left behind ---------------------------------------------------------------------
//
// It is released, and that is tried again until it is read to have come of it. Once its client is
// back, the block is the client's.

namespace {

constexpr uint16_t BLOCK = 47387;
constexpr uint32_t FREE = 1, BLOCKED = 0, ELSE = 2;
constexpr uint64_t GONE = 400 * S;  // its client, last heard at 2 s, has been gone for its 300

tgw::Message block(uint8_t entry = 0, uint16_t reg = BLOCK) {
  auto m = arm(entry, reg, BLOCKED, FREE);
  auto release = tgw::Option::u8(Tag::RELEASE, 1);
  release.tag |= tgw::CRITICAL;
  m.options.push_back(release);
  return m;
}

void pump_states(Pump &pump, uint32_t value, uint64_t at_us) {
  pump.exchange(telegram(0x68, {uint8_t(BLOCK), uint8_t(BLOCK >> 8), uint8_t(value), 0}), tgw::Exchange::Reply::NONE, 0,
                at_us, 0);
}

void pump_takes(Gateway &g, Pump &pump, uint8_t token, uint64_t at_us) {
  const QueuedRequest *queued = g.engine.reply_for(0x20, token, at_us);
  CHECK(queued != nullptr);
  if (queued == nullptr)
    return;
  auto data = telegram(token, {});
  size_t len = queued->data.size();
  data.insert(data.end(), queued->data.begin(), queued->data.end());
  pump.exchange(data, tgw::Exchange::Reply::QUEUED, len, at_us, at_us);
}

void pump_answers(Pump &pump, uint8_t with, uint64_t at_us) {
  pump.exchange(telegram(0x6C, {with}), tgw::Exchange::Reply::NONE, 0, at_us, 0);
}

// Thermaestro has activated a block, and is gone.
struct Left {
  std::shared_ptr<Store> store = std::make_shared<Store>();
  Gateway g{store};
  Pump pump{g, {{BLOCK, FREE}}};
  int lost{0};  // the next so many writes are accepted, and nothing comes of them

  explicit Left(bool says_so = true, bool sends = true) {
    Client client(g, A, 0, {asking(300)});
    CHECK(is_answer(kept_answer(g, client, says_so ? block() : arm(0, BLOCK, BLOCKED, FREE), 2 * S), ArmResult::ARMED));
    if (!sends)
      return;
    client.writes(BLOCK, BLOCKED, 2 * S);
    pump.cycle(2 * S);
    pump.writes.clear();
  }

  void run(uint64_t from_us, uint64_t until_us) {
    for (uint64_t t = from_us; t <= until_us; t += S) {
      auto before = pump.registers;
      size_t had = pump.writes.size();
      pump.run(t, t);
      written(g, A, t + 2000);
      if (pump.writes.size() != had && lost > 0) {
        lost--;
        pump.registers = before;
      }
    }
  }

  void states(uint32_t value, uint64_t at_us) {
    pump_states(pump, value, at_us);
  }

  void takes(uint8_t token, uint64_t at_us) {
    pump_takes(g, pump, token, at_us);
  }

  void answers(uint8_t with, uint64_t at_us) {
    pump_answers(pump, with, at_us);
  }

  Client back(uint64_t at_us) {
    return Client(g, B, at_us, {asking(300), lasting()});
  }

  std::pair<size_t, size_t> counts() const {
    return g.failsafe().counts(id(THERMAESTRO));
  }

  bool says(TriggeredOutcome outcome) const {
    auto reports = g.failsafe().reports(id(THERMAESTRO), GONE);
    return reports.size() == 1 && is_triggered(reports[0], 0, outcome);
  }
};

using Counts = std::pair<size_t, size_t>;
const Writes RELEASED{{BLOCK, FREE}};

}  // namespace

TEST(block_the_gateway_says_that_it_does_this) {
  Gateway g;
  CHECK(opt(Client(g, A, 0).welcome, Tag::FEATURES) & tgw::feature::RELEASES);
  Gateway keyless(nullptr, false);
  tgw::Message hello;
  hello.type = MessageType::HELLO;
  hello.id = 1;
  auto data = tgw::encode(hello);
  auto replies = decoded_to(keyless.control->handle(data.data(), data.size(), A, 0), A);
  CHECK(replies.size() == 1 && !(opt(replies[0], Tag::FEATURES) & tgw::feature::RELEASES));
}

TEST(block_it_is_released_and_read_to_be) {
  Left l;
  l.run(GONE, GONE + 3 * S);
  CHECK(l.pump.writes == RELEASED && l.says(TriggeredOutcome::UNVERIFIED) && l.counts() == Counts(0, 1));
  l.run(GONE + 4 * S, GONE + 20 * S);
  CHECK(l.pump.writes == RELEASED && l.says(TriggeredOutcome::RESTORED));
  l.pump.registers[BLOCK] = BLOCKED;  // someone's, now
  l.run(GONE + 21 * S, GONE + 2000 * S);
  CHECK(l.pump.writes == RELEASED);
}

TEST(block_it_is_tried_again_until_something_comes_of_it) {
  for (int lost : {1, 3, 6}) {
    Left l;
    l.lost = lost;
    l.run(GONE, GONE + 2000 * S);
    CHECK(l.pump.writes == Writes(lost + 1, {BLOCK, FREE}));
    CHECK(l.pump.registers[BLOCK] == FREE && l.says(TriggeredOutcome::RESTORED));
  }
  for (bool refuses : {false, true}) {
    Left l;
    (refuses ? l.pump.refuses : l.pump.silent) = true;
    l.run(GONE, GONE + 300 * S);
    CHECK(l.pump.registers[BLOCK] == BLOCKED);
    l.pump.refuses = l.pump.silent = false;
    l.run(GONE + 301 * S, GONE + 1500 * S);
    CHECK(l.pump.registers[BLOCK] == FREE && l.says(TriggeredOutcome::RESTORED));
  }
}

TEST(block_ever_less_often_but_never_less_than_every_quarter_of_an_hour) {
  Left l;
  l.lost = 1000;
  std::vector<uint64_t> times;
  for (uint64_t at = GONE; at < GONE + 20000 * S; at += S) {
    size_t had = l.pump.writes.size();
    l.run(at, at);
    if (l.pump.writes.size() != had)
      times.push_back(at);
  }
  CHECK(times.size() > 10);
  uint64_t before = 0, last = 0;
  for (size_t i = 1; i < times.size(); i++) {
    last = times[i] - times[i - 1];
    CHECK(last >= before);
    if (i == 1)
      CHECK(last <= tgw::Failsafe::RELEASE_AGAIN_US + 5 * S);
    before = last;
  }
  CHECK(last >= tgw::Failsafe::RELEASE_AGAIN_MOST_US && last <= tgw::Failsafe::RELEASE_AGAIN_MOST_US + 5 * S);
  CHECK(l.says(TriggeredOutcome::UNVERIFIED));
}

TEST(block_whoever_wrote_the_same_since_but_an_entry_that_doesnt_say_so_isnt) {
  for (bool says_so : {true, false}) {
    Left l(says_so);
    Client(l.g, B, 3 * S, {}, RIG).writes(BLOCK, BLOCKED, 3 * S);
    l.pump.cycle(3 * S);
    l.pump.writes.clear();
    l.run(GONE, GONE + 2000 * S);
    CHECK(l.pump.writes == (says_so ? RELEASED : Writes{}));
    CHECK(l.says(says_so ? TriggeredOutcome::RESTORED : TriggeredOutcome::NO_ANSWER));
  }
}

TEST(block_isnt_released_that_the_pump_hasnt_said_it_accepted) {
  for (bool refused : {true, false}) {
    Left l(true, false);
    l.pump.registers[BLOCK] = BLOCKED;
    Client client(l.g, A, 3 * S, {asking(300)});
    client.writes(BLOCK, BLOCKED, 3 * S);
    l.takes(0x6B, 3 * S);
    if (refused)
      l.answers(0, 3 * S + 1000);
    l.run(20 * S, 21 * S);
    // Its own word for it goes too, as another writes the same after it.
    Client(l.g, C, 22 * S, {}, RIG).writes(BLOCK, BLOCKED, 22 * S);
    l.pump.cycle(22 * S);
    l.pump.writes.clear();
    l.run(GONE, GONE + 100 * S);
    CHECK(l.pump.writes.empty() && l.says(TriggeredOutcome::NO_ANSWER));
  }
}

TEST(block_nor_one_the_pump_said_was_another_since) {
  for (bool waiting : {false, true}) {
    Left l;
    if (waiting) {
      l.g.control->tick(GONE);
      l.pump.cycle(GONE, {0x69});
      l.states(ELSE, GONE + 1);
    } else {
      l.states(ELSE, 30 * S);
    }
    l.run(GONE + S, GONE + 100 * S);
    CHECK(l.pump.writes.empty() && l.says(TriggeredOutcome::NO_ANSWER));
  }
  Left l;
  l.pump.registers[BLOCK] = ELSE;
  l.run(GONE, GONE + 100 * S);
  CHECK(l.pump.writes.empty() && l.says(TriggeredOutcome::SKIPPED));
}

TEST(block_a_register_that_never_answers_keeps_no_other_waiting) {
  Gateway g(std::make_shared<Store>());
  Pump pump{g, {}};
  Client client(g, A, 0, {asking(300)});
  for (int n = 0; n < 4; n++) {
    CHECK(is_answer(kept_answer(g, client, block(n, BLOCK + n), (2 + n) * S), ArmResult::ARMED));
    client.writes(BLOCK + n, BLOCKED, (2 + n) * S);
    pump.cycle((2 + n) * S);
  }
  pump.writes.clear();
  auto run = [&](uint64_t from_us, uint64_t until_us) {
    for (uint64_t t = from_us; t <= until_us; t += S) {
      pump.run(t, t);
      written(g, A, t + 2000);
    }
  };
  pump.deaf = BLOCK;
  run(GONE, GONE + 200 * S);
  CHECK(pump.registers[BLOCK] == BLOCKED);
  for (int n = 1; n < 4; n++)
    CHECK(pump.registers[BLOCK + n] == FREE);
  CHECK(g.failsafe().counts(id(THERMAESTRO)) == Counts(1, 3));  // nothing was written to it, so nothing is reported
  pump.deaf.reset();
  run(GONE + 201 * S, GONE + 1300 * S);
  CHECK(pump.registers[BLOCK] == FREE && g.failsafe().counts(id(THERMAESTRO)) == Counts(0, 4));
}

TEST(block_a_client_that_is_back_has_it_at_once_where_nothing_was_written) {
  for (int step : {0, 1, 2}) {  // the read waits, or is taken; or the write waits
    Left l;
    l.g.control->tick(GONE);
    if (step == 1)
      l.takes(0x69, GONE);
    if (step == 2) {
      l.pump.cycle(GONE, {0x69});
      CHECK((l.g.engine.depths()[{0x20, 0x6B}] == 1));
    }
    Client client = l.back(GONE + S);
    CHECK((told(client) == std::vector<size_t>{1, 0, 0}));
    l.run(GONE + 2 * S, GONE + 290 * S);
    CHECK(l.pump.writes.empty() && l.counts() == Counts(1, 0));
    CHECK(is_answer(kept_answer(l.g, client, simple(MessageType::DISARM), GONE + 291 * S), ArmResult::DISARMED));
  }
}

TEST(block_what_the_pump_has_taken_is_finished_and_told_first) {
  Left l;
  l.g.control->tick(GONE);
  l.pump.cycle(GONE, {0x69});
  l.takes(0x6B, GONE + S);
  Client client = l.back(GONE + 2 * S);
  CHECK((told(client) == std::vector<size_t>{0, 0, 0}));
  for (const auto &msg : {block(), simple(MessageType::DISARM), simple(MessageType::ACK_TRIGGERED)})
    CHECK(is_answer(client.send(msg, GONE + 2 * S), ArmResult::REFUSED, ArmRefusal::TRIGGERED));
  l.answers(1, GONE + 3 * S);
  CHECK(l.counts() == Counts(0, 1) && l.says(TriggeredOutcome::UNVERIFIED));
  l.run(GONE + 4 * S, GONE + 290 * S);
  CHECK(l.pump.writes.empty());
}

TEST(block_nothing_is_begun_while_its_client_is_there_and_gone_again_it_goes_on) {
  for (bool acknowledged : {false, true}) {
    Left l;
    l.lost = 1;
    l.run(GONE, GONE + 3 * S);
    Client client = l.back(GONE + 4 * S);
    CHECK((told(client) == std::vector<size_t>{0, 1, 1}));
    if (acknowledged) {
      for (int twice : {0, 1})
        CHECK(is_answer(kept_answer(l.g, client, simple(MessageType::ACK_TRIGGERED, 0, 8 + twice), GONE + 4 * S),
                        ArmResult::ARMED));
      CHECK(l.counts() == Counts(1, 0));
    } else {
      for (const auto &msg : {block(), simple(MessageType::DISARM)})
        CHECK(is_answer(client.send(msg, GONE + 4 * S), ArmResult::REFUSED, ArmRefusal::TRIGGERED));
    }
    l.pump.writes.clear();
    l.run(GONE + 5 * S, GONE + 303 * S);
    CHECK(l.pump.writes.empty());
    l.run(GONE + 304 * S, GONE + 340 * S);
    CHECK(l.pump.writes == RELEASED && l.says(TriggeredOutcome::RESTORED));
  }
}

TEST(block_a_report_of_what_isnt_released_yet_is_never_dropped) {
  Left l;
  for (uint64_t t = GONE; t < GONE + 40ull * 24 * 3600 * S; t += 300 * S) {
    l.pump.run(t, t);
    l.pump.registers[BLOCK] = BLOCKED;
  }
  CHECK(l.says(TriggeredOutcome::UNVERIFIED));
}

// Handed over to be kept as the pump takes it, before anything else can happen.
TEST(block_a_gateway_that_lost_power_says_that_it_may_have_written_and_goes_on) {
  Left l;
  l.g.control->tick(GONE);
  l.pump.cycle(GONE, {0x69});
  l.takes(0x6B, GONE + S);
  Gateway again(l.store);
  CHECK(again.failsafe().counts(id(THERMAESTRO)) == Counts(0, 1));
  Pump pump{again, {{BLOCK, BLOCKED}}};
  pump.run(S, 290 * S);
  CHECK(pump.writes.empty());
  pump.run(GONE, GONE + 20 * S);
  CHECK(pump.writes == RELEASED);
  auto reports = again.failsafe().reports(id(THERMAESTRO), GONE);
  CHECK(reports.size() == 1 && is_triggered(reports[0], 0, TriggeredOutcome::RESTORED));
}

TEST(block_is_released_though_that_cant_be_kept) {
  Left l;
  for (uint64_t t = GONE; t <= GONE + 20 * S; t += S) {
    l.pump.run(t, t);
    written(l.g, A, t + 2000, false);
  }
  CHECK(l.pump.registers[BLOCK] == FREE && l.says(TriggeredOutcome::RESTORED));
}

TEST(block_armed_again_for_the_same_it_stays_known_to_be_activated) {
  Left l;
  Client client = l.back(10 * S);
  CHECK(is_answer(kept_answer(l.g, client, block(), 11 * S), ArmResult::ARMED));
  client.send(simple(MessageType::BYE), 12 * S);
  l.run(GONE, GONE + 20 * S);
  CHECK(l.pump.writes == RELEASED);
}

// Saved before there was a byte for it: no entry is a block's then.
TEST(block_what_was_kept_before_doesnt_say_it) {
  Left l;
  using Armed = tgw::FailsafeSaved::Armed;
  CHECK(l.store->saved->clients[0].armed[0].block == (Armed::RELEASES | Armed::ACCEPTED | Armed::RECENT));
  l.store->saved->clients[0].armed[0].block = 0;
  l.store->saved->clients[0].armed[0].wrote = 0;
  Gateway again(l.store);
  Pump pump{again, {{BLOCK, BLOCKED}}};
  pump.run(GONE, GONE + 20 * S);
  CHECK(pump.writes.empty());
}

// The control port asks none of these for a client that was granted nothing. It isn't to rest on that.
TEST(unread_nor_does_any_of_what_it_is_asked) {
  for (int what : {0, 1, 2}) {
    auto store = kept_entry();
    bool readable = false;
    tgw::FailsafeHooks hooks;
    hooks.load = [&](tgw::FailsafeSaved &saved) {
      saved = *store->saved;
      return readable ? tgw::Loaded::FOUND : tgw::Loaded::UNREADABLE;
    };
    hooks.save = [](const tgw::FailsafeSaved &) {};
    request_queues_type queues;
    tgw::Engine engine{queues, {READ_KEY, WRITE_KEY}, 3};
    tgw::Failsafe failsafe{engine, 0, hooks};
    readable = true;
    for (uint64_t t = 1; t <= 10; t++) {
      if (what == 0)
        failsafe.disarm(id(RIG), 3, t, 0, t * S);
      else if (what == 1)
        failsafe.ack_triggered(id(RIG), 3, t, 0, t * S);
      else
        failsafe.arm(id(RIG), arm(3), 16, 300, 0, t * S);
      failsafe.saved(true);
      failsafe.tick(t * S);
    }
    CHECK(failsafe.clients().count(id(THERMAESTRO)) == 1);
  }
}

// Read before the pump had accepted it, and answered only after that.
TEST(block_what_was_so_before_it_was_activated_says_nothing_of_it) {
  Left l(true, false);
  Client client(l.g, A, 3 * S, {asking(300)});
  client.send(read_of(BLOCK), 3 * S);
  l.takes(0x69, 3 * S);
  client.writes(BLOCK, BLOCKED, 3 * S);
  l.pump.cycle(3 * S + 1000, {0x6B});
  l.pump.exchange(telegram(0x6A, {uint8_t(BLOCK), uint8_t(BLOCK >> 8), uint8_t(FREE), 0, 0, 0}),
                  tgw::Exchange::Reply::NONE, 0, 3 * S + 5000, 0);
  Client(l.g, C, 5 * S, {}, RIG).writes(BLOCK, BLOCKED, 5 * S);  // so that only that it was activated counts
  l.pump.cycle(5 * S);
  l.pump.writes.clear();
  l.run(GONE, GONE + 20 * S);
  CHECK(l.pump.writes == RELEASED);
}

TEST(block_gone_again_it_is_tried_at_once_however_long_the_pause_was) {
  Left l;
  l.lost = 1000;
  l.run(GONE, GONE + 3000 * S);
  uint64_t at = GONE + 3001 * S;
  for (l.pump.writes.clear(); l.pump.writes.empty() && at < GONE + 5000 * S; at += S)
    l.run(at, at);
  l.lost = 0;
  l.pump.writes.clear();
  l.back(at);  // right after an attempt: the next would be a quarter of an hour away
  l.run(at + S, at + 310 * S);
  CHECK(l.pump.writes == RELEASED);
}

TEST(block_a_report_stays_though_nothing_is_written_any_more) {
  Left l;
  l.lost = 1;
  l.run(GONE, GONE + 3 * S);
  l.pump.deaf = BLOCK;
  for (uint64_t t = GONE + 10 * S; t < GONE + 40ull * 24 * 3600 * S; t += 300 * S)
    l.pump.run(t, t);
  CHECK(l.pump.writes == RELEASED && l.says(TriggeredOutcome::UNVERIFIED));
}

// Whose the last write was says nothing new then: that it is being released is kept all the same.
TEST(block_that_it_is_being_released_is_kept_at_once_whoever_wrote_last) {
  Left l;
  Client(l.g, C, 3 * S, {}, RIG).writes(BLOCK, BLOCKED, 3 * S);
  l.pump.cycle(3 * S);
  l.g.control->tick(GONE);
  l.pump.cycle(GONE, {0x69});
  l.takes(0x6B, GONE + S);
  Gateway again(l.store);
  CHECK(again.failsafe().counts(id(THERMAESTRO)) == Counts(0, 1));
}

// --- From when on what is read counts ------------------------------------------------------------------
//
// Not while the pump has the write, nor right after, as it may show it only a while later. And a block
// that is read once its client's write can show was activated, though nobody heard the pump accept it.

namespace {

constexpr uint64_t SHOWS = tgw::Failsafe::SHOWS_US, GIVEN_UP = tgw::Engine::DEFAULT_ANSWER_TIMEOUT_US;
constexpr uint64_t OVER = 3 * S + GIVEN_UP;  // when a write that the pump took at 3 s is given up on
constexpr uint64_t SHOWN = OVER + SHOWS;
using Armed = tgw::FailsafeSaved::Armed;

void reads_block(Gateway &g, Pump &pump, Client &client, uint64_t at_us, uint16_t reg = BLOCK) {
  client.send(read_of(reg), at_us);
  pump.cycle(at_us, {0x69});
  written(g, A, at_us + 2000);
}

// A write that the pump accepts, and that nothing comes of.
void comes_to_nothing(Gateway &g, Pump &pump, Client &client, uint32_t value, uint64_t at_us, uint16_t reg = BLOCK) {
  auto before = pump.registers;
  client.writes(reg, value, at_us);
  pump.cycle(at_us, {0x6B});
  written(g, A, at_us + 2000);
  pump.registers = before;
  pump.writes.clear();
}

void runs(Gateway &g, Pump &pump, uint64_t from_us, uint64_t until_us) {
  for (uint64_t t = from_us; t <= until_us; t += S) {
    pump.run(t, t);
    written(g, A, t + 2000);
  }
}

// Whether the gateway releases it once its client is gone. If not, it says that it can't tell.
bool releases(Gateway &g, Pump &pump) {
  runs(g, pump, GONE, GONE + 100 * S);
  bool released = pump.writes == RELEASED;
  CHECK(released || pump.writes.empty());
  auto reports = g.failsafe().reports(id(THERMAESTRO), GONE);
  CHECK(reports.size() == 1 &&
        is_triggered(reports[0], 0, released ? TriggeredOutcome::RESTORED : TriggeredOutcome::NO_ANSWER));
  return released;
}

// The pump has taken Thermaestro's block at 3 s, and what it answered was lost.
struct Unheard : Left {
  Client client;

  explicit Unheard(bool says_so = true, uint8_t width = 2) : Left(says_so, false), client(g, A, 3 * S, {asking(300)}) {
    if (width != 2) {
      auto msg = block();
      msg.width = width;
      CHECK(is_answer(kept_answer(g, client, msg, 3 * S), ArmResult::ARMED));
    }
    client.writes(BLOCK, BLOCKED, 3 * S);
    takes(0x6B, 3 * S);
    g.control->tick(OVER);
    written(g, A, OVER + 1);
    pump.registers[BLOCK] = BLOCKED;
  }

  void reads(uint64_t at_us) {
    reads_block(g, pump, client, at_us);
  }
  void not_released(uint64_t at_us = 30 * S) {
    comes_to_nothing(g, pump, client, FREE, at_us);
  }
  uint8_t kept() const {
    return store->saved->clients[0].armed[0].block & (Armed::ACCEPTED | Armed::READ);
  }
};

}  // namespace

TEST(shown_a_block_that_is_read_is_released_though_nobody_heard_it_accepted) {
  for (int route : {0, 1, 2}) {  // read by its client, or another, or pushed
    Unheard u;
    if (route == 0) {
      u.reads(SHOWN);
    } else if (route == 1) {
      Client rig(u.g, B, 9 * S, {lasting()}, RIG);
      reads_block(u.g, u.pump, rig, SHOWN);
    } else {
      u.states(BLOCKED, SHOWN + 2 * S);
      written(u.g, A, SHOWN + 2 * S + 1);
    }
    u.not_released();
    CHECK(releases(u.g, u.pump));
  }
}

// Its client never tried. What the gateway reads before it writes counts as any reading.
TEST(shown_nor_does_the_gateways_own_release_that_comes_to_nothing_end_it) {
  for (int lost : {1, 3}) {
    Unheard u;
    u.lost = lost;
    u.run(GONE, GONE + 400 * S);
    CHECK(u.pump.writes == Writes(lost + 1, {BLOCK, FREE}));
    CHECK(u.pump.registers[BLOCK] == FREE && u.says(TriggeredOutcome::RESTORED));
  }
}

TEST(shown_it_stays_so_through_restarts_and_releases_that_come_to_nothing) {
  Unheard u;
  u.reads(SHOWN);
  u.not_released();
  auto store = u.store;
  for (int restart : {0, 1, 2}) {
    Gateway again(store);
    Pump pump{again, {{BLOCK, BLOCKED}}};
    runs(again, pump, GONE, GONE + 3 * S);
    CHECK(pump.writes == RELEASED);
    if (restart < 2)
      continue;  // nothing came of it, and it lost power
    pump.registers[BLOCK] = BLOCKED;
    runs(again, pump, GONE + 4 * S, GONE + 60 * S);
    CHECK(pump.writes == Writes(2, {BLOCK, FREE}) && pump.registers[BLOCK] == FREE);
  }
}

TEST(shown_how_it_is_known_is_told_apart_and_kept) {
  Unheard u;
  CHECK(u.kept() == 0);
  u.reads(SHOWN);
  CHECK(u.kept() == Armed::READ);
  Gateway again(u.store);
  const auto &entry = again.failsafe().clients().at(id(THERMAESTRO)).armed.at(0);
  CHECK(entry.activated == tgw::Activated::READ);
  u.client.writes(BLOCK, BLOCKED, 30 * S);
  u.pump.cycle(30 * S);
  written(u.g, A, 30 * S + 2000);
  CHECK(u.kept() == Armed::ACCEPTED);
  u.reads(50 * S);
  CHECK(u.kept() == Armed::ACCEPTED);
}

TEST(shown_not_one_whose_write_the_pump_never_got_or_refused) {
  for (bool refused : {false, true}) {
    Left l(true, false);
    l.pump.registers[BLOCK] = BLOCKED;  // someone else's
    Client client(l.g, A, 3 * S, {asking(300)});
    if (refused) {
      l.pump.refuses = true;
      client.writes(BLOCK, BLOCKED, 3 * S);
      l.pump.cycle(3 * S);
      written(l.g, A, 3 * S + 2000);
      l.pump.refuses = false;
    }
    reads_block(l.g, l.pump, client, 20 * S);
    comes_to_nothing(l.g, l.pump, client, FREE, 30 * S);
    CHECK(!releases(l.g, l.pump));
  }
}

TEST(shown_nor_one_read_before_it_could_show) {
  for (uint64_t at : {SHOWN - 1, SHOWN}) {
    Unheard u;
    u.reads(at);
    u.not_released();
    CHECK(releases(u.g, u.pump) == (at == SHOWN));
  }
}

TEST(shown_nor_one_read_while_the_pump_has_it) {
  Left l(true, false);
  l.pump.registers[BLOCK] = BLOCKED;
  Client client(l.g, A, 3 * S, {asking(300)});
  client.writes(BLOCK, BLOCKED, 3 * S);
  l.takes(0x6B, 3 * S);
  reads_block(l.g, l.pump, client, 4 * S);
  l.answers(0, 5 * S);  // refused, after all
  written(l.g, A, 5 * S + 1);
  comes_to_nothing(l.g, l.pump, client, FREE, 30 * S);
  CHECK(!releases(l.g, l.pump));
}

TEST(shown_nor_what_another_register_holds) {
  Unheard u;
  u.pump.registers[BLOCK + 1] = BLOCKED;
  reads_block(u.g, u.pump, u.client, 20 * S, BLOCK + 1);
  u.not_released();
  CHECK(!releases(u.g, u.pump));
}

// What the pump pushes is two bytes of a register's four.
TEST(shown_nor_half_of_a_value) {
  Unheard u(true, 4);
  u.states(BLOCKED, 25 * S);
  written(u.g, A, 25 * S + 1);
  CHECK(u.kept() == 0);
  u.reads(26 * S);
  CHECK(u.kept() == Armed::READ);
}

TEST(shown_nor_one_read_to_have_ended) {
  for (bool before : {false, true}) {
    Unheard u;
    if (before)
      u.reads(SHOWN);
    u.pump.registers[BLOCK] = ELSE;
    u.reads(20 * S);
    u.pump.registers[BLOCK] = BLOCKED;  // someone's
    u.reads(25 * S);
    CHECK(u.kept() == 0);
    u.not_released();
    CHECK(!releases(u.g, u.pump));
  }
}

TEST(shown_nor_one_that_another_wrote_over_before_it_was_read) {
  for (uint32_t value : {BLOCKED, ELSE}) {
    Unheard u;
    Client rig(u.g, B, 9 * S, {lasting()}, RIG);
    comes_to_nothing(u.g, u.pump, rig, value, 10 * S);
    u.reads(25 * S);
    u.not_released();
    CHECK(!releases(u.g, u.pump));
  }
}

TEST(shown_nor_an_ordinary_setting) {
  Unheard u(false);
  u.reads(SHOWN);
  CHECK(u.kept() == 0);
  u.not_released();
  CHECK(!releases(u.g, u.pump));
}

// The pump has accepted it, and shows it only a few seconds later.
TEST(shown_the_value_from_before_said_too_soon_doesnt_end_a_block) {
  for (bool heard : {true, false}) {
    for (bool pushed : {false, true}) {
      Left l(true, false);
      Client client(l.g, A, 3 * S, {asking(300)});
      client.writes(BLOCK, BLOCKED, 3 * S);
      l.takes(0x6B, 3 * S);
      uint64_t over = heard ? 4 * S : OVER;
      if (heard)
        l.answers(1, over);
      else
        l.g.control->tick(over);
      written(l.g, A, over + 1);
      if (pushed)
        l.states(FREE, over + 4 * S);
      else
        reads_block(l.g, l.pump, client, over + S);
      written(l.g, A, over + 5 * S);
      l.pump.registers[BLOCK] = BLOCKED;
      reads_block(l.g, l.pump, client, over + SHOWS);
      comes_to_nothing(l.g, l.pump, client, FREE, 30 * S);
      CHECK(releases(l.g, l.pump));
    }
  }
}

TEST(shown_said_once_it_would_show_it_does) {
  for (uint64_t after : {SHOWS - 1, SHOWS}) {
    Left l;                          // accepted 1 ms after 2 s
    l.pump.registers[BLOCK] = FREE;  // not kept
    Client rig(l.g, B, 3 * S, {lasting()}, RIG);
    reads_block(l.g, l.pump, rig, 2 * S + 1000 + after);
    l.pump.registers[BLOCK] = BLOCKED;
    CHECK(releases(l.g, l.pump) == (after < SHOWS));
  }
}

// A gateway that lost power right after it can't tell how long ago that was. One that did later can: what
// it reads at once then ends the block.
TEST(shown_after_a_loss_of_power_neither) {
  for (uint64_t lost_after : {uint64_t(1), SHOWS - 1, SHOWS + S}) {
    Left l;
    l.g.control->tick(2 * S + 1000 + lost_after);
    Gateway again(l.store);
    Pump pump{again, {{BLOCK, FREE}}};
    Client rig(again, B, 1 * S, {lasting()}, RIG);
    reads_block(again, pump, rig, 1 * S);
    pump.registers[BLOCK] = BLOCKED;
    CHECK(releases(again, pump) == (lost_after < SHOWS));
  }
}

// Then it may still have been about to do it as the gateway came back.
TEST(shown_nor_where_the_pump_had_only_just_taken_it) {
  for (bool given_up : {false, true}) {
    Left l(true, false);
    Client client(l.g, A, 3 * S, {asking(300)});
    client.writes(BLOCK, BLOCKED, 3 * S);
    l.takes(0x6B, 3 * S);
    l.g.control->tick(given_up ? OVER : 4 * S);
    Gateway again(l.store);
    Pump pump{again, {{BLOCK, FREE}}};
    Client rig(again, B, 0, {lasting()}, RIG);
    reads_block(again, pump, rig, GIVEN_UP + SHOWS - 1);
    pump.registers[BLOCK] = BLOCKED;
    reads_block(again, pump, rig, GIVEN_UP + SHOWS);
    const auto &entry = again.failsafe().clients().at(id(THERMAESTRO)).armed.at(0);
    CHECK(entry.activated == tgw::Activated::READ);
  }
}

// What was said too soon counts there: leaving it is what was chosen for those.
TEST(shown_an_ordinary_setting_isnt_restored_after_any_other_value) {
  Left l(false);
  l.pump.registers[BLOCK] = FREE;
  Client rig(l.g, B, 3 * S, {lasting()}, RIG);
  reads_block(l.g, l.pump, rig, 3 * S);
  l.pump.registers[BLOCK] = BLOCKED;
  CHECK(!releases(l.g, l.pump));
}

// Up to a release of its client's at 25 s, which comes to nothing.
TEST(shown_what_is_said_while_it_cant_be_read_what_there_is_counts_the_same) {
  using Values = std::vector<std::pair<uint64_t, uint32_t>>;
  struct Case {
    Values said;
    bool settled, released;
  };
  for (const Case &c : {
           Case{{{20, BLOCKED}}, false, true}, Case{{{14, BLOCKED}}, false, false},  // too soon
           Case{{{3, FREE}, {20, BLOCKED}}, false, true}, Case{{{20, ELSE}}, false, false},
           Case{{{20, BLOCKED}, {21, ELSE}}, false, false},
           Case{{{30, BLOCKED}}, false, false},            // only after another write
           Case{{{3, BLOCKED}}, true, true},               // long after it was activated
           Case{{{3, FREE}, {20, BLOCKED}}, true, false},  // the same, and it has ended
       }) {
    Unheard u;
    if (c.settled) {
      u.g.control->tick(SHOWN);
      written(u.g, A, SHOWN + 1);
    }
    u.store->unreadable = true;
    Gateway g(u.store);
    Pump pump{g, {{BLOCK, BLOCKED}}};
    Client client(g, A, 0, {lasting()}), rig(g, B, 0, {lasting()}, RIG);
    bool wrote = false;
    for (const auto &[at, value] : c.said) {
      if (at > 25 && !wrote) {
        comes_to_nothing(g, pump, client, FREE, 25 * S);
        wrote = true;
      }
      pump.registers[BLOCK] = value;
      reads_block(g, pump, rig, at * S);
      pump.registers[BLOCK] = BLOCKED;
    }
    if (!wrote)
      comes_to_nothing(g, pump, client, FREE, 25 * S);
    u.store->unreadable = false;
    g.control->tick(40 * S);
    written(g, A, 40 * S + 1);
    CHECK(armed_numbers(g) == std::set<uint8_t>{0});
    CHECK(releases(g, pump) == c.released);
  }
}

// The block may be theirs by then.
TEST(shown_nor_what_is_read_meanwhile_while_the_pump_has_anothers_write) {
  Unheard u;
  u.store->unreadable = true;
  Gateway g(u.store);
  Pump pump{g, {{BLOCK, BLOCKED}}};
  Client rig(g, B, 0, {lasting()}, RIG);
  rig.writes(BLOCK, BLOCKED, 19 * S);
  pump_takes(g, pump, 0x6B, 19 * S);
  reads_block(g, pump, rig, 20 * S);
  pump_answers(pump, 1, 21 * S);
  written(g, A, 21 * S + 1);
  u.store->unreadable = false;
  g.control->tick(40 * S);
  written(g, A, 40 * S + 1);
  CHECK(!releases(g, pump));
}

TEST(shown_nor_half_of_a_value_meanwhile) {
  for (bool whole : {false, true}) {
    Unheard u(true, 4);
    u.store->unreadable = true;
    Gateway g(u.store);
    Pump pump{g, {{BLOCK, BLOCKED}}};
    Client rig(g, B, 0, {lasting()}, RIG);
    if (whole)
      reads_block(g, pump, rig, 20 * S);
    else
      pump_states(pump, BLOCKED, 20 * S);
    written(g, A, 20 * S + 2001);
    u.store->unreadable = false;
    g.control->tick(40 * S);
    written(g, A, 40 * S + 1);
    CHECK(u.kept() == (whole ? Armed::READ : 0));
  }
}

// Not of when the pump took it: what was read in between says nothing of what came of it. Accepted,
// refused, or never answered; told at once, or in a session that comes later.
TEST(shown_the_report_is_of_when_its_write_was_over) {
  for (int answer : {1, 0, -1}) {
    for (bool here : {true, false}) {
      Left l;
      l.g.control->tick(GONE);
      l.pump.cycle(GONE, {0x69});
      l.takes(0x6B, GONE + S);
      if (here)
        l.back(GONE + 2 * S);
      uint64_t over = answer < 0 ? GONE + S + GIVEN_UP : GONE + 4 * S;
      if (answer < 0)
        l.g.control->tick(over);
      else
        l.answers(answer, over);
      auto told = here ? l.g.failsafe().reports(id(THERMAESTRO), GONE + 9 * S) : l.back(GONE + 9 * S).after_welcome;
      CHECK(told.size() == 1 && is_triggered(told[0], 0, TriggeredOutcome::UNVERIFIED));
      CHECK(told.size() == 1 && told[0].triggered_us == over);
    }
  }
}

// It looks again only once its own release would show.
TEST(shown_a_reading_that_came_too_soon_never_has_it_written_again_at_once) {
  Left l;
  l.g.control->tick(GONE);
  l.pump.cycle(GONE, {0x69});
  l.takes(0x6B, GONE + S);
  l.answers(1, GONE + 2 * S);
  l.run(GONE + 3 * S, GONE + 2 * S + SHOWS - 1);  // not done yet
  CHECK(l.pump.writes.empty());
  l.pump.registers[BLOCK] = FREE;
  l.run(GONE + 2 * S + SHOWS, GONE + 30 * S);
  CHECK(l.pump.writes.empty() && l.says(TriggeredOutcome::RESTORED));
}

// Another program's, accepted right before the gateway reads that the block is there.
TEST(shown_a_change_that_doesnt_show_yet_isnt_written_over) {
  for (int beside : {-1, 0, 1}) {
    for (bool done : {true, false}) {
      Left l;
      Client rig(l.g, C, GONE - 2 * S, {lasting()}, RIG);
      comes_to_nothing(l.g, l.pump, rig, ELSE, GONE - 2 * S, BLOCK + beside);
      l.run(GONE - S, GONE + 5 * S);
      CHECK(l.pump.writes.empty());
      if (done)
        l.pump.registers[BLOCK] = ELSE;
      l.run(GONE + 6 * S, GONE + 60 * S);
      CHECK(l.pump.writes == (done ? Writes{} : RELEASED));
      CHECK(l.says(done ? TriggeredOutcome::SKIPPED : TriggeredOutcome::RESTORED));
    }
  }
}

TEST(shown_nor_where_another_register_was_written_after_it) {
  Left l;
  Client rig(l.g, C, GONE - 4 * S, {lasting()}, RIG);
  comes_to_nothing(l.g, l.pump, rig, ELSE, GONE - 3 * S);
  comes_to_nothing(l.g, l.pump, rig, ELSE, GONE - 2 * S, BLOCK + 9);
  l.run(GONE - S, GONE + 5 * S);
  CHECK(l.pump.writes.empty());
}

// Whether a reading counts is a matter of when it was asked for, and not of what has happened elsewhere
// since: `meanwhile` after the other's change can't but show, or not at all (0).
TEST(shown_nor_where_another_is_written_while_it_is_being_read) {
  const uint64_t shows = GONE + SHOWS;
  for (int beside : {-1, 0, 1}) {
    for (int64_t asked : {-int64_t(S), int64_t(-1), int64_t(0), int64_t(1)}) {
      for (uint16_t elsewhere : {uint16_t(BLOCK - 2), uint16_t(BLOCK + 2), OFFSET}) {
        for (uint64_t meanwhile : {uint64_t(1), uint64_t(2), S, uint64_t(0)}) {
          Left l;
          Client rig(l.g, C, GONE - S, {lasting()}, RIG);
          rig.writes(BLOCK + beside, ELSE, GONE - S);
          l.takes(0x6B, GONE - S);
          l.answers(1, GONE);
          l.g.control->tick(shows - 2 * S);
          uint64_t at = shows + asked;
          l.takes(0x69, at);
          if (meanwhile != 0) {
            rig.writes(elsewhere, 8, at + 1);
            l.takes(0x6B, at + 1);
            l.answers(1, at + 1 + meanwhile);
          }
          l.pump.exchange(telegram(0x6A, {uint8_t(BLOCK), uint8_t(BLOCK >> 8), uint8_t(BLOCKED), 0, 0, 0}),
                          tgw::Exchange::Reply::NONE, 0, at + 2 * S, 0);
          written(l.g, A, at + 2 * S);
          CHECK(l.g.queues[WRITE_KEY].empty() == (asked < 0));
          CHECK(l.g.queues[READ_KEY].empty() == (asked >= 0));
        }
      }
    }
  }
}

TEST(shown_but_one_that_was_refused_doesnt_hold_it_up) {
  Left l;
  Client rig(l.g, C, GONE - 4 * S, {lasting()}, RIG);
  l.pump.refuses = true;
  comes_to_nothing(l.g, l.pump, rig, ELSE, GONE - 2 * S);
  l.pump.refuses = false;
  l.run(GONE - S, GONE + 5 * S);
  CHECK(l.pump.writes == RELEASED);
}

TEST(shown_but_one_two_registers_away_doesnt_hold_it_up) {
  Left l;
  Client rig(l.g, C, GONE - 2 * S, {lasting()}, RIG);
  comes_to_nothing(l.g, l.pump, rig, ELSE, GONE - 2 * S, BLOCK + 2);
  l.run(GONE - S, GONE + 5 * S);
  CHECK(l.pump.writes == RELEASED);
}

// --- The runs of the Python gateway --------------------------------------------------------------------
//
// Its own, taken step by step: this one is to have the same after each (vectors/README.md). `TGW_RUNS`
// names a longer file of them.

namespace {

struct Replay {
  std::shared_ptr<Store> store = std::make_shared<Store>();
  Gateway g{store};
  Pump pump{g, {}};
  Client own{g, A, 0, {asking(300), lasting()}};
  Client rig{g, B, 0, {lasting()}, RIG};
  uint64_t rig_heard{S};

  explicit Replay(bool release) {
    auto msg = release ? block() : arm(0, BLOCK, BLOCKED, FREE);
    auto answers = own.send(msg, S);
    auto later = written(g, A, S);
    answers.insert(answers.end(), later.begin(), later.end());
    CHECK(is_answer(answers, ArmResult::ARMED));
  }

  void does(uint64_t at, const std::string &what, const std::string &who, uint16_t reg, uint32_t value) {
    Client &client = who == "own" ? own : rig;
    g.control->tick(at);
    if (at >= rig_heard + 150 * S) {
      rig.send(simple(MessageType::KEEPALIVE), at);
      rig_heard = at;
    }
    if (what == "writes") {
      client.writes(reg, value, at);
      pump_takes(g, pump, 0x6B, at);
    } else if (what == "answers") {
      pump_answers(pump, value, at);
    } else if (what == "asks") {
      client.send(read_of(reg), at);
      pump_takes(g, pump, 0x69, at);
    } else if (what == "says") {
      pump.exchange(telegram(0x6A, {uint8_t(reg), uint8_t(reg >> 8), uint8_t(value), uint8_t(value >> 8), 0, 0}),
                    tgw::Exchange::Reply::NONE, 0, at, 0);
    } else if (what == "gateway_asks") {
      pump_takes(g, pump, 0x69, at);
    } else if (what == "gateway_writes") {
      pump_takes(g, pump, 0x6B, at);
    } else {
      CHECK(what == "nothing" || what == "gives_up");
    }
    written(g, A, at);
  }

  std::string state() {
    std::ostringstream out;
    out << !g.queues[READ_KEY].empty() << ' ' << !g.queues[WRITE_KEY].empty() << ' ';
    const auto &known = g.failsafe().clients().at(id(THERMAESTRO));
    auto found = known.armed.find(0);
    if (found == known.armed.end()) {
      out << "- -";
    } else {
      static const char *const HOW[] = {"no", "accepted", "read"};
      out << found->second.wrote << ' ' << HOW[static_cast<int>(found->second.activated)];
    }
    auto report = known.triggered.find(0);
    if (report == known.triggered.end())
      out << " -";
    else
      out << ' ' << static_cast<int>(report->second.outcome);
    return out.str();
  }
};

}  // namespace

TEST(runs_of_the_python_gateway_come_to_the_same) {
  const char *longer = std::getenv("TGW_RUNS");
  std::ifstream in(longer != nullptr ? longer : "vectors/failsafe-runs.txt");
  CHECK(in.good());
  std::unique_ptr<Replay> run;
  std::string line, so_far;
  size_t steps = 0, differ = 0;
  bool differs = false;
  while (std::getline(in, line)) {
    if (line.rfind("case ", 0) == 0) {
      run = std::make_unique<Replay>(line == "case block");
      so_far.clear();
      differs = false;
      continue;
    }
    so_far += "\n    " + line;
    if (differs || !run)
      continue;
    std::istringstream words(line);
    uint64_t at;
    std::string what, who, colon, expected;
    uint32_t reg, value;
    words >> at >> what >> who >> reg >> value >> colon;
    CHECK(words.good() && colon == ":");
    std::getline(words >> std::ws, expected);
    run->does(at, what, who, reg, value);
    steps++;
    auto got = run->state();
    if (got != expected) {
      differs = true;
      if (++differ <= 3)
        CHECK_MSG(got == expected, got + so_far);
    }
  }
  CHECK(steps > 1000);
  CHECK(differ == 0);
  if (longer != nullptr)
    std::printf("%zu steps replayed, %zu runs differ\n", steps, differ);
}
