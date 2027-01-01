#include "TgwFailsafe.h"

#include <algorithm>
#include <cstring>
#include <iterator>
#include <tuple>

namespace esphome {
namespace nibegw {
namespace tgw {

namespace {

const char *outcome_name(TriggeredOutcome outcome) {
  switch (outcome) {
    case TriggeredOutcome::RESTORED:
      return "RESTORED";
    case TriggeredOutcome::REFUSED:
      return "REFUSED";
    case TriggeredOutcome::SKIPPED:
      return "SKIPPED";
    case TriggeredOutcome::NO_ANSWER:
      return "NO_ANSWER";
    case TriggeredOutcome::UNVERIFIED:
      return "UNVERIFIED";
  }
  return "?";
}

uint32_t mask(uint8_t width) {
  return width >= 4 ? 0xFFFFFFFF : (uint32_t(1) << (8 * width)) - 1;
}

uint32_t le(const uint8_t *data, size_t len) {
  uint32_t value = 0;
  for (size_t i = 0; i < len; i++)
    value |= uint32_t(data[i]) << (8 * i);
  return value;
}

// The value the entry's write restores, at its width: the write's four value bytes.
uint32_t restores(const FailsafeEntry &entry) {
  return le(entry.frame.data() + 5, 4) & mask(entry.width);
}

// The register's value in a 0x6A answer: two 16-bit words after the register, the first
// the low half.
std::optional<uint32_t> value_of(const std::vector<uint8_t> &payload, uint8_t width) {
  if (payload.size() < 2u + width)
    return std::nullopt;
  return le(payload.data() + 2, width);
}

std::vector<uint8_t> read_request(uint16_t reg) {
  std::vector<uint8_t> frame{bus::START_REPLY, bus::READ_TOKEN_CMD, 2, uint8_t(reg & 0xFF), uint8_t(reg >> 8)};
  frame.push_back(bus_checksum(frame.data(), frame.size()));
  return frame;
}

// What is kept of what is known of an entry.
std::tuple<bool, Activated, bool> known_of(const FailsafeEntry &entry) {
  return {entry.wrote, entry.activated, entry.recent};
}

Message report(const FailsafeOutcome &o, uint64_t now_us) {
  Message m;
  m.type = MessageType::TRIGGERED;
  m.gw_time_us = now_us;
  m.entry = o.entry;
  m.outcome = static_cast<uint8_t>(o.outcome);
  m.reg = o.reg;
  m.read = o.read;
  m.triggered_us = o.triggered_us;
  return m;
}

uint16_t clamp_failsafe(uint32_t seconds) {
  return std::min<uint32_t>(std::max<uint32_t>(seconds, Failsafe::FAILSAFE_MIN_S), Failsafe::FAILSAFE_MAX_S);
}

}  // namespace

void Said::add(uint32_t held, uint8_t len, bool before_any) {
  differs |= (held ^ value) & mask(std::min(size, len));
  if (len > size) {
    value = held;
    size = len;
  }
  if (before_any)
    before = std::max(before, len);
}

bool Said::another_than(const FailsafeEntry &entry) const {
  return (((value ^ entry.expected) | differs) & mask(std::min(size, entry.width))) != 0;
}

Failsafe::Failsafe(Engine &engine, uint64_t now_us, FailsafeHooks hooks, Whose whose)
    : engine_(engine),
      hooks_(std::move(hooks)),
      whose_(std::move(whose)),
      started_us_(now_us),
      saved_us_(now_us),
      read_us_(now_us) {
  engine_.on_write = [this](const Passed &write) { passed_(write); };
  engine_.on_value = [this](const Stated &stated) { seen_(stated); };
  load_(now_us);
}

// --- the client ---------------------------------------------------------------------------

std::optional<Failsafe::Grant> Failsafe::grant(const ClientId &client, uint32_t asked_s, uint32_t asked_entries,
                                               uint64_t asker, uint64_t now_us) {
  if (unread_)
    return std::nullopt;
  uint16_t seconds = clamp_failsafe(asked_s);
  auto known = clients_.find(client);
  if (known == clients_.end()) {
    if (holding_(client) >= MAX_CLIENTS) {
      log_("fail-safe timeout: entries are held for " + std::to_string(MAX_CLIENTS) + " other clients");
      return std::nullopt;
    } else {
      Client fresh;
      fresh.failsafe_us = uint64_t(seconds) * 1000000;
      fresh.heard_us = now_us;
      known = clients_.emplace(client, std::move(fresh)).first;
    }
  }
  uint64_t before = known->second.failsafe_us;
  known->second.failsafe_us = uint64_t(seconds) * 1000000;
  if (before != known->second.failsafe_us && occupies_(client))
    dirty_ = true;
  bool waits = false;
  if (!established())
    waits = !once_kept_({Awaiting::What::GRANTED, asker, client, {}, {}, {}, before}, now_us);
  return Grant{uint8_t(std::min<uint32_t>(asked_entries, ENTRIES)), waits};
}

uint16_t Failsafe::failsafe_s(const ClientId &client) const {
  auto known = clients_.find(client);
  return known == clients_.end() ? 0 : known->second.failsafe_us / 1000000;
}

std::pair<size_t, size_t> Failsafe::counts(const ClientId &client) const {
  auto known = clients_.find(client);
  if (known == clients_.end())
    return {0, 0};
  size_t armed = 0, triggered = 0;
  for (const auto &[number, entry] : known->second.armed)
    armed += known->second.triggered.count(number) == 0;
  for (const auto &[number, outcome] : known->second.triggered)
    triggered += !being_triggered_(client, number);
  return {armed, triggered};
}

void Failsafe::heard(const ClientId &client, uint64_t now_us) {
  auto known = clients_.find(client);
  if (known == clients_.end())
    return;
  known->second.heard_us = now_us;
  hand_over_(client, known->second, now_us);
  size_t before = queue_.size();
  queue_.erase(std::remove_if(queue_.begin(), queue_.end(), [&](const auto &queued) { return queued.first == client; }),
               queue_.end());
  if (queue_.size() != before)
    log_("fail-safe timeout: the client is back, " + std::to_string(before - queue_.size()) + " entries left armed");
  for (auto &[number, entry] : known->second.armed)
    entry.tries = 0, entry.next_us = 0;
}

void Failsafe::hand_over_(const ClientId &client, Client &known, uint64_t now_us) {
  if (!current_ || !pending_ || current_->first != client || !current_->second.release)
    return;
  bool withdrawn = engine_.cancel(this, pending_->first, now_us);
  if (pending_->second == Step::WRITE && !withdrawn)
    return;  // the pump has it
  known.armed[current_->second.number] = current_->second;
  current_.reset();
  pending_.reset();
}

std::optional<Message> Failsafe::arm(const ClientId &client, const Message &msg, uint8_t entries, uint16_t failsafe_s,
                                     uint64_t asker, uint64_t now_us) {
  ArmRefusal refusal = refusal_(msg, entries);
  if (refusal == ArmRefusal::NONE)
    refusal = triggered_refusal_(client, msg.entry);
  auto known = clients_.find(client);
  if (refusal == ArmRefusal::NONE && !occupies_(client) && holding_(client) >= MAX_CLIENTS)
    refusal = ArmRefusal::NO_ROOM;
  if (refusal != ArmRefusal::NONE)
    return armed_answer_(msg.entry, ArmResult::REFUSED, msg.id, refusal);
  if (known == clients_.end()) {  // it held nothing, and was forgotten while its session lasted
    Client fresh;
    fresh.failsafe_us = uint64_t(clamp_failsafe(failsafe_s)) * 1000000;
    fresh.heard_us = now_us;
    known = clients_.emplace(client, std::move(fresh)).first;
  }
  auto &armed = known->second.armed;
  std::optional<FailsafeEntry> before;
  auto found = armed.find(msg.entry);
  if (found != armed.end())
    before = found->second;
  FailsafeEntry entry{msg.entry, msg.width, msg.reg, msg.expected, msg.frame};
  const Option *asked = find_option(msg.options, Tag::RELEASE);
  bool release = asked != nullptr && asked->as_uint() != 0;
  if (before && before->same_value(entry)) {
    // The same value again, in a new session or to restore another: who wrote it stands.
    entry = *before;
    entry.frame = msg.frame;
  }
  entry.release = release;
  armed[msg.entry] = std::move(entry);
  Message answer = armed_answer_(msg.entry, ArmResult::ARMED, msg.id);
  return once_kept_({Awaiting::What::ARMED, asker, client, answer, before, {}, 0}, now_us);
}

// Kept before it is confirmed: a client told "armed" may stop, and a reboot of the gateway after
// that must still trigger the entry; and one told "disarmed" is never to have it come back.
std::optional<Message> Failsafe::once_kept_(Awaiting waiting, uint64_t now_us) {
  save(now_us);
  if (!hooks_.save)
    return waiting.answer;  // nothing is kept through a reboot anyway
  awaiting_.push_back(std::move(waiting));
  return std::nullopt;
}

std::vector<Failsafe::Awaiting> Failsafe::saved(bool ok) {
  std::vector<Awaiting> done = std::move(awaiting_);
  awaiting_.clear();
  handed_ = learned_ = false;
  failed_ = !ok;
  if (ok)
    return done;
  // Not kept, so not done: everything goes back to what it was, newest first.
  for (auto it = done.rbegin(); it != done.rend(); ++it) {
    auto known = clients_.find(it->client);
    if (known != clients_.end()) {
      if (it->what == Awaiting::What::GRANTED)
        known->second.failsafe_us = it->failsafe_us;
      else if (it->report)
        known->second.triggered[it->answer.entry] = *it->report;
      else if (it->entry)
        known->second.armed[it->answer.entry] = *it->entry;
      else if (it->what == Awaiting::What::ARMED)
        known->second.armed.erase(it->answer.entry);
    }
    it->answer.result = static_cast<uint8_t>(ArmResult::REFUSED);
    it->answer.detail = static_cast<uint16_t>(ArmRefusal::NOT_STORED);
  }
  log_("fail-safe timeout: what is held couldn't be saved");
  dirty_ = true;
  return done;
}

std::optional<Message> Failsafe::disarm(const ClientId &client, uint8_t entry, uint32_t id, uint64_t asker,
                                        uint64_t now_us) {
  ArmRefusal refusal = triggered_refusal_(client, entry);
  if (refusal != ArmRefusal::NONE)
    return armed_answer_(entry, ArmResult::REFUSED, id, refusal);
  auto known = clients_.find(client);
  std::optional<FailsafeEntry> before;
  if (known != clients_.end()) {
    auto found = known->second.armed.find(entry);
    if (found != known->second.armed.end()) {
      before = found->second;
      known->second.armed.erase(found);
    }
  }
  Message answer = armed_answer_(entry, ArmResult::DISARMED, id);
  if (!before && established())
    return answer;  // it holds none, and nor does what is kept
  return once_kept_({Awaiting::What::ARMED, asker, client, answer, before, {}, 0}, now_us);
}

// An entry being triggered, or whose outcome isn't acknowledged, keeps its number: a report for
// it is then always for what the client armed last.
ArmRefusal Failsafe::triggered_refusal_(const ClientId &client, uint8_t entry) const {
  auto known = clients_.find(client);
  if (known != clients_.end() && known->second.triggered.count(entry) != 0)
    return ArmRefusal::TRIGGERED;
  return being_triggered_(client, entry) ? ArmRefusal::TRIGGERED : ArmRefusal::NONE;
}

bool Failsafe::being_triggered_(const ClientId &client, uint8_t entry) const {
  return current_ && current_->first == client && current_->second.number == entry;
}

std::optional<Message> Failsafe::ack_triggered(const ClientId &client, uint8_t entry, uint32_t id, uint64_t asker,
                                               uint64_t now_us) {
  if (being_triggered_(client, entry))
    return armed_answer_(entry, ArmResult::REFUSED, id, ArmRefusal::TRIGGERED);
  auto known = clients_.find(client);
  std::optional<FailsafeOutcome> before;
  if (known != clients_.end()) {
    auto found = known->second.triggered.find(entry);
    if (found != known->second.triggered.end()) {
      before = found->second;
      known->second.triggered.erase(found);
    }
  }
  // Whether the entry is armed: a block that wasn't read as released, or one whose report was lost
  // with the power before it was kept.
  bool armed = known != clients_.end() && known->second.armed.count(entry) != 0;
  Message answer = armed_answer_(entry, armed ? ArmResult::ARMED : ArmResult::DISARMED, id);
  if (!before && established())
    return answer;
  return once_kept_({Awaiting::What::ACKNOWLEDGED, asker, client, answer, {}, before, 0}, now_us);
}

void Failsafe::stop(uint64_t now_us) {
  if (current_) {
    auto known = clients_.find(current_->first);
    if (known != clients_.end())
      known->second.armed.emplace(current_->second.number, current_->second);
  }
  current_.reset();
  pending_.reset();
  queue_.clear();
  save(now_us);
}

std::vector<Message> Failsafe::reports(const ClientId &client, uint64_t now_us) const {
  std::vector<Message> out;
  auto known = clients_.find(client);
  if (known == clients_.end())
    return out;
  for (const auto &[entry, outcome] : known->second.triggered) {
    if (!being_triggered_(client, entry))  // else what comes of it is open
      out.push_back(report(outcome, now_us));
  }
  return out;
}

std::vector<std::pair<ClientId, Message>> Failsafe::just_triggered(uint64_t now_us) {
  std::vector<std::pair<ClientId, Message>> out;
  for (const auto &[client, outcome] : just_triggered_)
    out.emplace_back(client, report(outcome, now_us));
  just_triggered_.clear();
  return out;
}

// Whether the gateway holds something for `client`: an entry armed, a report, or the entry being
// triggered, which is neither until its outcome is kept, but is saved as armed meanwhile.
bool Failsafe::occupies_(const ClientId &client) const {
  auto known = clients_.find(client);
  if (known != clients_.end() && known->second.holds())
    return true;
  return current_ && current_->first == client;
}

// How many other clients the gateway holds something for.
size_t Failsafe::holding_(const ClientId &client) const {
  size_t n = 0;
  for (const auto &[c, known] : clients_) {
    if (c != client && occupies_(c))
      n++;
  }
  return n;
}

ArmRefusal Failsafe::refusal_(const Message &msg, uint8_t entries) {
  if (msg.entry >= entries)
    return ArmRefusal::NO_SUCH_ENTRY;
  if (msg.width != 1 && msg.width != 2 && msg.width != 4)
    return ArmRefusal::BAD_WIDTH;
  if (!valid_reply(msg.frame) || msg.frame[1] != bus::WRITE_TOKEN_CMD || msg.frame[2] != 6)
    return ArmRefusal::INVALID_FRAME;
  if (le(msg.frame.data() + 3, 2) != msg.reg)
    return ArmRefusal::REGISTER_MISMATCH;
  return ArmRefusal::NONE;
}

Message Failsafe::armed_answer_(uint8_t entry, ArmResult result, uint32_t id, ArmRefusal detail) {
  Message m;
  m.type = MessageType::ARMED;
  m.id = id;
  m.entry = entry;
  m.result = static_cast<uint8_t>(result);
  m.detail = static_cast<uint16_t>(detail);
  return m;
}

// --- triggering -------------------------------------------------------------------------------

void Failsafe::tick(uint64_t now_us) {
  for (auto &[client, known] : clients_) {
    if (known.armed.empty() || since_us(now_us, known.heard_us) < known.failsafe_us)
      continue;
    size_t due = 0;
    bool first = false;
    for (const auto &[number, entry] : known.armed) {
      bool waits = now_us < entry.next_us;
      for (const auto &queued : queue_)
        waits = waits || (queued.first == client && queued.second.number == number);
      if (waits)
        continue;
      // Behind those that wait: each has one attempt, and then it is another's turn.
      queue_.emplace_back(client, entry);
      due++;
      first = first || entry.tries == 0;
    }
    if (first)
      log_("fail-safe timeout: a client offline for " + std::to_string(known.failsafe_us / 1000000) + " s, restoring " +
           std::to_string(due));
  }
  if (!current_)
    next_(now_us);
  now_shows_(now_us);
  forget_(now_us);
  if (unread_) {
    if (since_us(now_us, read_us_) >= SAVE_AGAIN_US)
      load_(now_us);
  } else if (dirty_ && since_us(now_us, saved_us_) >= (failed_ ? SAVE_AGAIN_US : SAVE_EVERY_US)) {
    save(now_us);
  }
}

// Kept too, so that what is read right after a restart counts.
void Failsafe::now_shows_(uint64_t now_us) {
  bool changed = now_known_([&](const ClientId &, FailsafeEntry &entry) {
    if (entry.recent && entry.under_way == 0 && now_us >= entry.shows_us)
      entry.recent = false;
  });
  if (changed)
    save(now_us);
}

// Drop the reports nobody acknowledged in time, then the clients holding nothing whose
// sessions have gone quiet.
void Failsafe::forget_(uint64_t now_us) {
  for (auto &[client, known] : clients_) {
    for (auto it = known.triggered.begin(); it != known.triggered.end();) {
      // That it was written is news as long as it isn't released.
      bool open = known.armed.count(it->first) != 0 || being_triggered_(client, it->first);
      if (!open && since_us(now_us, it->second.stored_us) >= REPORT_KEPT_US) {
        log_("fail-safe timeout: entry " + std::to_string(it->first) + "'s report was never acknowledged");
        it = known.triggered.erase(it);
        dirty_ = true;
      } else {
        ++it;
      }
    }
  }
  for (auto it = clients_.begin(); it != clients_.end();) {
    const auto &[client, known] = *it;
    bool busy = current_ && current_->first == client;
    for (const auto &queued : queue_)
      busy = busy || queued.first == client;
    for (const auto &waiting : awaiting_)
      busy = busy || waiting.client == client;
    if (!known.holds() && !busy && since_us(now_us, known.heard_us) >= known.failsafe_us)
      it = clients_.erase(it);
    else
      ++it;
  }
}

void Failsafe::on_message(const Message &message, uint64_t now_us) {
  if (!pending_ || message.id != pending_->first || !current_)
    return;
  FailsafeEntry entry = current_->second;
  Step step = pending_->second;
  FailsafeOutcome no_answer{entry.number, TriggeredOutcome::NO_ANSWER, entry.reg, 0, 0, 0};
  if (message.type == MessageType::FATE) {
    auto stage = static_cast<Stage>(message.stage);
    auto reason = static_cast<DropReason>(message.detail);
    if (stage == Stage::SENT && step == Step::READ) {
      asked_us_ = message.stage_time_us;
    } else if (step == Step::WRITE && stage == Stage::DROPPED &&
               (reason == DropReason::EXPIRED || reason == DropReason::CANCELLED)) {
      read_(now_us);  // it never went out: its reading had grown too old
    } else if (stage == Stage::DROPPED || stage == Stage::PUMP_NAK) {
      unanswered_(entry, now_us);
    }
    return;
  }
  if (message.type != MessageType::ANSWER)
    return;
  if (message.status != static_cast<uint8_t>(AnswerStatus::OK)) {
    unanswered_(entry, now_us);
    return;
  }
  Exchange telegram =
      make_exchange(message.frame.data(), message.frame.size(), false, Exchange::Reply::NONE, 0, now_us, 0);
  if (!telegram.parsed) {
    unanswered_(entry, now_us);
    return;
  }
  const auto &payload = telegram.payload;
  if (step == Step::READ) {
    auto value = value_of(payload, entry.width);
    if (!value || le(payload.data(), 2) != entry.reg) {
      unanswered_(entry, now_us);
    } else if (*value == restores(entry)) {
      // Already back: a triggering before a restart wrote it, or someone restored it.
      done_({entry.number, TriggeredOutcome::RESTORED, entry.reg, *value, 0, 0}, now_us);
    } else if (*value != (entry.expected & mask(entry.width))) {
      // Someone changed it while the client was offline: theirs stands.
      done_({entry.number, TriggeredOutcome::SKIPPED, entry.reg, *value, 0, 0}, now_us);
    } else if (disturbed_ || may_not_show_(entry.reg)) {
      read_(now_us);
    } else if (!entry.may_write()) {
      log_("fail-safe timeout: " + std::to_string(entry.reg) + " holds the value of entry " +
           std::to_string(entry.number) + ", which its client wasn't the last to write");
      done_(no_answer, now_us);
    } else {
      uint64_t since = since_us(now_us, asked_us_);
      if (since + 1000 > WITHIN_US)
        read_(now_us);
      else
        request_(bus::WRITE_TOKEN_CMD, entry.frame, Step::WRITE, WITHIN_US - since, now_us);
    }
  } else if (entry.release) {
    again_(now_us);  // what came of it, reading it is to say
  } else {
    bool taken = !payload.empty() && payload[0] == 1;
    done_(
        {entry.number, taken ? TriggeredOutcome::RESTORED : TriggeredOutcome::REFUSED, entry.reg, entry.expected, 0, 0},
        now_us);
  }
}

void Failsafe::next_(uint64_t now_us) {
  while (!queue_.empty()) {
    auto [client, entry] = queue_.front();
    queue_.pop_front();
    auto known = clients_.find(client);
    if (known == clients_.end())
      continue;
    auto found = known->second.armed.find(entry.number);
    if (found == known->second.armed.end() || found->second != entry)
      continue;  // disarmed or armed anew since the triggering began: the client knows best
    current_ = std::make_pair(client, found->second);
    known->second.armed.erase(found);
    dirty_ = true;
    until_us_ = now_us + TRIGGER_US;
    read_(now_us);
    return;
  }
}

// What the current entry's register holds, as often as its write can't follow in time. In the end
// it is given up on: nothing has been written then.
void Failsafe::read_(uint64_t now_us) {
  if (!current_)
    return;
  const FailsafeEntry entry = current_->second;
  uint64_t left = since_us(until_us_, now_us);
  if (left < 1000) {  // a time to live of 0 would be none at all
    unanswered_(entry, now_us);
    return;
  }
  disturbed_ = false;
  asked_us_ = now_us;
  request_(bus::READ_TOKEN_CMD, read_request(entry.reg), Step::READ, std::min(left, TRIGGER_US), now_us);
}

// A write has passed through the gateway, or been answered. If it is another's, to what is being
// restored, the reading may be from before it: read again. A write carries two registers' worth,
// so its neighbors count too.
void Failsafe::passed_(const Passed &write) {
  bool over = write.what != Passed::What::TAKEN;
  if (write.client == this)
    now_written_(write.at_us, over);
  remember_(write);
  if (write.client == this)
    return;
  if (over && write.what != Passed::What::REFUSED) {
    // What a reading that was asked for before this may not show is needed until it is read.
    uint64_t asked_us = current_ ? std::min(asked_us_, write.at_us) : write.at_us;
    for (auto it = others_.begin(); it != others_.end();)
      it = asked_us < it->second + SHOWS_US ? std::next(it) : others_.erase(it);
    others_[write.reg] = write.at_us;
  }
  if (!current_ || !pending_)
    return;
  int apart = int(write.reg) - int(current_->second.reg);
  if (apart < -1 || apart > 1)
    return;
  disturbed_ = true;
  withdraw_();
}

// The current entry's reading may be from before what someone else has written shows.
bool Failsafe::may_not_show_(uint16_t reg) const {
  for (const auto &[other, over_us] : others_) {
    int apart = int(other) - int(reg);
    if (apart >= -1 && apart <= 1 && asked_us_ < over_us + SHOWS_US)
      return true;
  }
  return false;
}

// The write of the entry being triggered, if it waits yet: its fate has it read again.
void Failsafe::withdraw_() {
  if (pending_ && pending_->second == Step::WRITE)
    engine_.cancel(this, pending_->first, 0);
}

// The pump may have taken the release of a block. Until it is read to have come of it, its client is
// to know that, whatever becomes of the gateway; and, once that write is `over`, when it was: nothing
// read before that tells what came of it.
void Failsafe::now_written_(uint64_t now_us, bool over) {
  if (!current_ || !current_->second.release)
    return;
  const auto &entry = current_->second;
  auto known = clients_.find(current_->first);
  if (known == clients_.end())
    return;
  bool news = !over && known->second.triggered.count(entry.number) == 0;
  dirty_ = dirty_ || news;
  news_ = news_ || news;
  known->second.triggered[entry.number] =
      FailsafeOutcome{entry.number, TriggeredOutcome::UNVERIFIED, entry.reg, entry.expected, now_us, now_us};
}

// Whether each entry for its register has its client's write as the last, and whether that was
// accepted. Handed over to be kept at once: a gateway that lost power before that would know what was
// so before.
void Failsafe::remember_(const Passed &write) {
  const ClientId *whose = write.client != nullptr && write.client != this && whose_ ? whose_(write.client) : nullptr;
  Meanwhile *since = unread_ ? meanwhile_of_(write.reg) : nullptr;
  if (since != nullptr) {
    if (write.what == Passed::What::TAKEN) {
      since->under_way++;
    } else {
      since->under_way -= since->under_way != 0;
      if (write.what != Passed::What::REFUSED) {
        since->passed = true;
        since->over_us = write.at_us;
      }
    }
  }
  bool changed = now_known_([&](const ClientId &client, FailsafeEntry &entry) {
    if (entry.reg != write.reg)
      return;
    if (write.what == Passed::What::TAKEN) {
      entry.under_way++;
      entry.wrote_before = entry.wrote;
      entry.wrote = whose != nullptr && *whose == client && ((write.value ^ entry.expected) & mask(entry.width)) == 0;
      entry.recent = entry.recent || (entry.release && entry.wrote);
      return;
    }
    entry.under_way -= entry.under_way != 0;
    if (write.what == Passed::What::REFUSED) {  // it has set nothing: what was so before is so yet
      entry.wrote = entry.wrote_before;
      return;
    }
    if (entry.release && entry.wrote) {  // no other is under way, so it is its client's
      if (write.what == Passed::What::ACCEPTED)
        entry.activated = Activated::ACCEPTED;
      entry.shows_us = write.at_us + SHOWS_US;
    }
    entry.wrote_before = false;
    entry.over_us = write.at_us;
  });
  if (changed || news_)
    save(write.at_us);
  news_ = false;
}

// Its client's own, once nothing else can have shown. A block was activated then, if nobody heard that
// before.
void Failsafe::read_there_(FailsafeEntry &entry) const {
  if (!entry.release || entry.activated != Activated::NO)
    return;
  log_("fail-safe timeout: " + std::to_string(entry.reg) + " holds the block of entry " + std::to_string(entry.number) +
       ", whose acceptance was never heard");
  entry.activated = Activated::READ;
}

// The pump says what a register holds. If that isn't what a client wrote there before, its value
// is there no more, whatever is found there later. If it is, and a block, it has been activated. Kept
// before anyone is told of it (`learned`).
void Failsafe::seen_(const Stated &stated) {
  if (unread_ && stated.from_us >= int64_t(started_us_)) {
    Meanwhile *since = meanwhile_of_(stated.reg);
    if (since != nullptr) {
      uint8_t len = std::min<size_t>(stated.len, 4);
      Said &said = stated.from_us < int64_t(all_shows_us_()) ? since->early : since->said;
      said.add(le(stated.value, len), len, !since->passed && since->under_way == 0);
    }
  }
  bool changed = now_known_([&](const ClientId &client, FailsafeEntry &entry) {
    size_t size = std::min<size_t>(entry.width, stated.len);
    if (entry.reg != stated.reg || size == 0)
      return;
    bool shows = !entry.release || stated.from_us >= int64_t(entry.shows_us);
    bool since_over = stated.from_us >= int64_t(entry.over_us);
    if (((le(stated.value, size) ^ entry.expected) & mask(size)) == 0) {
      if (entry.wrote && entry.under_way == 0 && since_over && shows && size == entry.width)
        read_there_(entry);
      return;
    }
    if (!shows)
      return;
    entry.activated = Activated::NO;
    if (!since_over)
      return;
    if (entry.under_way == 0)  // else what is under way may come after it
      entry.wrote = false;
    entry.wrote_before = false;
  });
  if (!changed)
    return;
  save(stated.at_us);
  learned_ = handed_;
}

// Where it is noted what is learned of this register; nullptr if there is no room.
Meanwhile *Failsafe::meanwhile_of_(uint16_t reg) {
  auto found = meanwhile_.find(reg);
  if (found != meanwhile_.end())
    return &found->second;
  if (meanwhile_.size() >= MEANWHILE) {
    missed_ = true;
    return nullptr;
  }
  return &meanwhile_[reg];
}

// Tells an entry that was read only now what was learned since the start; whether that is news.
bool Failsafe::caught_up_(FailsafeEntry &entry) const {
  const auto was = known_of(entry);
  auto found = meanwhile_.find(entry.reg);
  if (found != meanwhile_.end()) {
    const Meanwhile &since = found->second;
    bool early = !entry.recent;  // else what was said so soon tells nothing
    bool another = since.said.another_than(entry) || (early && since.early.another_than(entry));
    if (entry.wrote && !another && (since.said.before >= entry.width || (early && since.early.before >= entry.width)))
      read_there_(entry);
    bool its = entry.wrote && !another && !since.passed;
    entry.under_way = since.under_way;
    entry.wrote = its && since.under_way == 0;
    entry.wrote_before = its && since.under_way != 0;
    if (another)
      entry.activated = Activated::NO;
    entry.over_us = std::max(entry.over_us, since.over_us);
  } else if (missed_) {
    entry.wrote = false;
    entry.activated = Activated::NO;
  }
  return known_of(entry) != was;
}

// Tells each entry what was learned; whether that is another than was so for any. If the one being
// triggered isn't to be written by that, no write of it that waits yet is sent.
bool Failsafe::now_known_(const std::function<void(const ClientId &, FailsafeEntry &)> &now) {
  bool changed = false;
  auto tell = [&](const ClientId &client, FailsafeEntry &entry) {
    const auto was = known_of(entry);
    now(client, entry);
    changed = changed || known_of(entry) != was;
  };
  for (auto &[client, known] : clients_) {
    for (auto &[number, entry] : known.armed)
      tell(client, entry);
  }
  if (current_) {
    tell(current_->first, current_->second);
    if (!current_->second.may_write())
      withdraw_();
  }
  // One that comes back if what waits can't be kept.
  for (auto &waiting : awaiting_) {
    if (waiting.entry)
      tell(waiting.client, *waiting.entry);
  }
  return changed;
}

void Failsafe::request_(uint8_t token, std::vector<uint8_t> frame, Step step, uint64_t ttl_us, uint64_t now_us) {
  next_id_++;
  pending_ = std::make_pair(next_id_, step);
  Message request;
  request.type = MessageType::REQUEST;
  request.id = next_id_;
  request.address = bus::MODBUS40_ADDR;
  request.token = token;
  request.request_flags = request_flag::EXPECT_ANSWER;
  request.ttl_ms = ttl_us / 1000;
  request.frame = std::move(frame);
  engine_.submit(this, request, now_us);
}

void Failsafe::unanswered_(const FailsafeEntry &entry, uint64_t now_us) {
  if (entry.release)
    again_(now_us);
  else
    done_({entry.number, TriggeredOutcome::NO_ANSWER, entry.reg, 0, 0, 0}, now_us);
}

// This attempt to release a block is over, and what came of it isn't known. It is armed as before;
// the next is due in a while, if its client isn't heard until then.
void Failsafe::again_(uint64_t now_us) {
  if (!current_)
    return;
  auto [client, entry] = *current_;
  uint64_t wait = std::min(RELEASE_AGAIN_US << std::min<uint8_t>(entry.tries, 16), RELEASE_AGAIN_MOST_US);
  entry.next_us = now_us + wait;
  entry.tries += entry.tries != 0xFF;
  auto known = clients_.find(client);
  if (known != clients_.end()) {
    known->second.armed[entry.number] = entry;
    auto told = known->second.triggered.find(entry.number);
    if (told != known->second.triggered.end())
      just_triggered_.emplace_back(client, told->second);
  }
  current_.reset();
  pending_.reset();
  next_(now_us);
}

void Failsafe::done_(const FailsafeOutcome &outcome, uint64_t now_us) {
  if (!current_)
    return;
  ClientId client = current_->first;
  log_("fail-safe timeout: entry " + std::to_string(outcome.entry) + " (" + std::to_string(outcome.reg) +
       "): " + outcome_name(outcome.outcome));
  FailsafeOutcome stored = outcome;
  stored.triggered_us = now_us;
  stored.stored_us = now_us;
  auto known = clients_.find(client);
  if (known != clients_.end())
    known->second.triggered[stored.entry] = stored;
  just_triggered_.emplace_back(client, stored);
  current_.reset();
  pending_.reset();
  dirty_ = true;
  save(now_us);  // a triggering is kept at once: a reboot must not trigger it again
  next_(now_us);
}

// --- kept through a reboot ----------------------------------------------------------------

void Failsafe::save(uint64_t now_us) {
  saved_us_ = now_us;
  dirty_ = false;
  if (!hooks_.save)
    return;
  if (unread_) {  // what is there may still be to restore
    dirty_ = true;
    return;
  }
  FailsafeSaved saved{};
  saved.magic = FailsafeSaved::MAGIC;
  for (const auto &[client, known] : clients_) {
    // The entry being triggered is still to be restored until its outcome is kept: a restart
    // triggers it again, and its read then shows whether this triggering already did.
    std::map<uint8_t, FailsafeEntry> armed = known.armed;
    bool triggering = current_ && current_->first == client;
    if (triggering)
      armed.emplace(current_->second.number, current_->second);
    if (armed.empty() && known.triggered.empty())
      continue;
    if (saved.client_count == FailsafeSaved::CLIENTS)
      break;
    auto &c = saved.clients[saved.client_count++];
    std::memcpy(c.id, client.data(), std::min(client.size(), FailsafeSaved::ID_LEN));
    c.failsafe_s = known.failsafe_us / 1000000;
    for (const auto &[number, entry] : armed) {
      if (c.armed_count == FailsafeSaved::ENTRIES || entry.frame.size() != FailsafeSaved::FRAME_LEN)
        continue;
      auto &a = c.armed[c.armed_count++];
      a.number = entry.number;
      a.width = entry.width;
      a.reg = entry.reg;
      a.expected = entry.expected;
      std::memcpy(a.frame, entry.frame.data(), FailsafeSaved::FRAME_LEN);
      a.wrote = entry.wrote ? 1 : 0;
      a.block = (entry.release ? a.RELEASES : 0) | (entry.activated == Activated::ACCEPTED ? a.ACCEPTED : 0) |
                (entry.activated == Activated::READ ? a.READ : 0) | (entry.recent ? a.RECENT : 0);
    }
    for (const auto &[number, outcome] : known.triggered) {
      if (c.triggered_count == FailsafeSaved::ENTRIES)
        break;
      auto &f = c.triggered[c.triggered_count++];
      f.entry = outcome.entry;
      f.outcome = static_cast<uint8_t>(outcome.outcome);
      f.reg = outcome.reg;
      f.read = outcome.read;
    }
  }
  handed_ = true;
  hooks_.save(saved);
}

void Failsafe::load_(uint64_t now_us) {
  FailsafeSaved saved{};
  read_us_ = saved_us_ = now_us;
  Loaded loaded = hooks_.load ? hooks_.load(saved) : Loaded::NOTHING;
  unread_ = loaded == Loaded::UNREADABLE;
  if (unread_)
    log_("fail-safe timeout: what was saved can't be read for now");
  if (unread_)
    return;
  bool news = false;
  if (loaded == Loaded::FOUND)
    news = take_(saved, now_us);
  meanwhile_.clear();
  missed_ = false;
  if (news)
    save(now_us);
}

// What was kept, and what each entry of it is to know of since the start; whether that is news.
bool Failsafe::take_(const FailsafeSaved &saved, uint64_t now_us) {
  // One in another form is lost: nothing is confirmed until it is written over.
  dirty_ = failed_ = true;
  if (saved.magic != FailsafeSaved::MAGIC || saved.client_count > FailsafeSaved::CLIENTS) {
    log_("fail-safe timeout: what was saved is in another form, so lost");
    return false;
  }
  bool news = false;
  clients_.clear();
  for (size_t i = 0; i < saved.client_count; i++) {
    const auto &c = saved.clients[i];
    if (c.armed_count > FailsafeSaved::ENTRIES || c.triggered_count > FailsafeSaved::ENTRIES) {
      log_("fail-safe timeout: what was saved is in another form, so lost");
      clients_.clear();
      return false;
    }
    Client known;
    known.failsafe_us = uint64_t(clamp_failsafe(c.failsafe_s)) * 1000000;
    known.heard_us = now_us;
    for (size_t j = 0; j < c.armed_count; j++) {
      const auto &a = c.armed[j];
      FailsafeEntry entry{a.number, a.width, a.reg, a.expected,
                          std::vector<uint8_t>(a.frame, a.frame + FailsafeSaved::FRAME_LEN)};
      entry.wrote = a.wrote == 1;
      entry.release = (a.block & a.RELEASES) != 0;
      if ((a.block & a.ACCEPTED) != 0)
        entry.activated = Activated::ACCEPTED;
      else if ((a.block & a.READ) != 0)
        entry.activated = Activated::READ;
      entry.recent = (a.block & a.RECENT) != 0;
      entry.over_us = started_us_;
      entry.shows_us = entry.recent ? all_shows_us_() : started_us_;
      news = caught_up_(entry) || news;
      known.armed[a.number] = std::move(entry);
    }
    for (size_t j = 0; j < c.triggered_count; j++) {
      const auto &f = c.triggered[j];
      known.triggered[f.entry] =
          FailsafeOutcome{f.entry, static_cast<TriggeredOutcome>(f.outcome), f.reg, f.read, 0, known.heard_us};
    }
    if (known.holds())
      clients_[ClientId(reinterpret_cast<const char *>(c.id), FailsafeSaved::ID_LEN)] = std::move(known);
  }
  dirty_ = failed_ = false;
  size_t armed = 0;
  for (const auto &[client, known] : clients_)
    armed += known.armed.size();
  log_("fail-safe timeout: " + std::to_string(armed) + " entries armed for " + std::to_string(clients_.size()) +
       " clients from what was saved");
  return news;
}

void Failsafe::log_(const std::string &text) const {
  if (hooks_.log)
    hooks_.log(text);
}

}  // namespace tgw
}  // namespace nibegw
}  // namespace esphome
