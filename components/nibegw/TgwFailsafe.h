#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "TgwEngine.h"
#include "TgwProtocol.h"

// The fail-safe timeout: restore what an offline client changed (gateway-protocol.md §15).
//
// An authenticated client arms entries: a register, the value it wrote, and the write that
// puts the register's earlier value back. Each client is known by the id it gives in HELLO,
// the same across its sessions, and has its own entries, its own fail-safe timeout and its own
// reports. Once no session of a client has said anything for its fail-safe timeout, each of its armed
// entries is triggered in turn: the gateway reads the register, and only where it still holds
// what the client wrote does it send the write. Someone who changed it meanwhile is never
// written over. Each entry triggers once; what came of it is kept until that client
// acknowledges it.
//
// That the register holds the entry's value doesn't say that the client wrote it: it may never
// have got to send it, or have restored the register since, and someone chosen the same. So each
// entry remembers whether the last write to its register that passed through the gateway was its
// client's, of its value. Where it wasn't, the entry is reported as NO_ANSWER, with nothing
// written: whose the value is, the client has to find out. The same where the pump has said since
// that the register held another value: read by anyone, or pushed. That holds until the pump is
// handed the write: one that waits is withdrawn.
//
// An entry that only releases a block (`release`) is another matter: left there, a block does harm.
// The gateway releases one that its client has activated, until the pump says that the register held
// another value, though it can't tell whose it is by now. That it was activated, the pump has said: by
// accepting its client's write, or, where that wasn't heard, by holding that value once the write could
// show, with no other write or value in between. It takes no answer of the pump's for its own: it reads
// what came of it, and tries again, ever less often, until the register holds something else. One
// attempt at a time, each in its turn, so that a register that never answers keeps no other waiting for
// long.
//
// It is the client's again once a session of the client is heard. From then on nothing is written:
// what the pump hasn't taken is withdrawn. Where it has taken the write, that can't be stopped: until
// it is over, the entry is counted neither as armed nor as reported, and can't be armed, disarmed or
// acknowledged. If anything was written and not read as released, the entry has a report
// (UNVERIFIED), and is the client's once it has acknowledged that; the entry is armed all the while,
// and if the client is gone again the gateway goes on.
//
// What a write has done shows only a while after it was accepted (SHOWS_US). What is read before that
// tells neither that a block was activated nor that it has ended, and nothing is written on it if
// someone else's write was that recent. And the report of a release is of when its write was over, not
// of when the pump took it: what was read in between says nothing of it.
//
// It is a client of the engine like any other: its reads and writes wait in the same
// queues, and a write waits for the one in flight. It is sent only within WITHIN_US of the
// reading it rests on, and only if no other write to the register has passed through the
// gateway since: otherwise the register is read again.
//
// There is no I/O here: what is held is handed to `save`, and what is said of an entry, or of a
// timeout, is said only once the platform is known to keep just that (`saved`, `established`):
// what is confirmed outlasts a loss of power. A save that failed leaves it unknown what is kept,
// and so does what can't be read: then nothing is confirmed.

namespace esphome {
namespace nibegw {
namespace tgw {

using ClientId = std::string;  // CLIENT_ID's 16 bytes

// Whether a block of its client's was there, and how that is known.
enum class Activated : uint8_t {
  NO,
  ACCEPTED,  // the pump accepted its client's write
  READ,      // nobody heard what it answered; once that write could show, it said the block was there
};

struct FailsafeEntry {
  uint8_t number{0};
  uint8_t width{0};
  uint16_t reg{0};
  uint32_t expected{0};
  std::vector<uint8_t> frame;
  // The last write to its register that the gateway passed on, and that wasn't refused, was its
  // client's, of this value; and the same before the one under way, should that be refused.
  // What it knows, not what it is: two are equal without them.
  bool wrote{false};
  bool wrote_before{false};
  uint8_t under_way{0};  // writes to its register that the pump may have taken, and hasn't answered
  // When the last that may have set something was over: what the pump looked at before that may be
  // from before it.
  uint64_t over_us{0};
  bool release{false};  // it blocks something, and to restore it only releases that
  // Of a block: it was, and the pump has said of no other value that it was there since.
  Activated activated{Activated::NO};
  // Of a block: from when on its client's latest write of it can't but show. What the pump looked at
  // before that tells nothing of it.
  uint64_t shows_us{0};
  bool recent{false};   // that wasn't yet, as far as is kept
  uint8_t tries{0};     // to release it, since its client was heard
  uint64_t next_us{0};  // not before this, again

  // What is there, if it is this value, is to be restored.
  bool may_write() const {
    return wrote || (release && activated != Activated::NO);
  }
  bool same_value(const FailsafeEntry &other) const {
    return number == other.number && width == other.width && reg == other.reg && expected == other.expected;
  }
  bool operator==(const FailsafeEntry &other) const {
    return same_value(other) && frame == other.frame && release == other.release;
  }
  bool operator!=(const FailsafeEntry &other) const {
    return !(*this == other);
  }
};

// What the pump has said that a register held.
struct Said {
  uint32_t value{0};    // the first
  uint32_t differs{0};  // the bits in which any other differed from that
  uint8_t size{0};      // that value's bytes; 0: none
  uint8_t before{0};    // the most bytes it said before any write to it

  void add(uint32_t held, uint8_t len, bool before_any);
  bool another_than(const FailsafeEntry &entry) const;
};

// What was learned of a register while it couldn't be read what entries there are.
struct Meanwhile {
  Said early;          // so soon after the start that a write from right before it may not have shown
  Said said;           // after that
  bool passed{false};  // a write to it has passed, and wasn't refused
  uint8_t under_way{0};
  uint64_t over_us{0};
};

struct FailsafeOutcome {
  uint8_t entry{0};
  TriggeredOutcome outcome{TriggeredOutcome::NO_ANSWER};
  uint16_t reg{0};
  uint32_t read{0};
  uint64_t triggered_us{0};  // 0 when it triggered before the gateway restarted
  uint64_t stored_us{0};     // when it was kept, on this boot's clock
};

// What is kept through a reboot, in one fixed layout so it can be saved as one blob.
struct FailsafeSaved {
  static constexpr uint32_t MAGIC = 0x32444754;  // "TGD2"
  static constexpr size_t CLIENTS = 4;
  static constexpr size_t ENTRIES = 16;
  static constexpr size_t FRAME_LEN = 10;  // C0 6B 06, the register and value, the checksum
  static constexpr size_t ID_LEN = 16;

  struct Armed {
    uint8_t number;
    uint8_t width;
    uint16_t reg;
    uint32_t expected;
    uint8_t frame[FRAME_LEN];
    uint8_t wrote;  // 0 in what was saved before there was one: not known, so not restored
    uint8_t block;  // these; 0 in what was saved before there was one
    static constexpr uint8_t RELEASES = 1, ACCEPTED = 2, READ = 4, RECENT = 8;
  };
  static_assert(sizeof(Armed) == 20, "what was saved before is read as it was");
  struct Triggered {
    uint8_t entry;
    uint8_t outcome;
    uint16_t reg;
    uint32_t read;
  };
  struct Client {
    uint8_t id[ID_LEN];
    uint16_t failsafe_s;
    uint8_t armed_count;
    uint8_t triggered_count;
    uint8_t reserved[4];
    Armed armed[ENTRIES];
    Triggered triggered[ENTRIES];
  };

  uint32_t magic;
  uint8_t client_count;
  uint8_t reserved[3];
  Client clients[CLIENTS];
};

enum class Loaded : uint8_t {
  NOTHING,     // nothing is kept, for certain
  FOUND,       // what is kept, if in another form
  UNREADABLE,  // something may be: it is tried again, and not written over
};

struct FailsafeHooks {
  std::function<Loaded(FailsafeSaved &)> load;
  // Hands over what is to be kept. Where it is set, the platform calls `Control::saved`
  // once it is written, or couldn't be, and what waits for it is answered only then.
  std::function<void(const FailsafeSaved &)> save;
  std::function<void(const std::string &)> log;
};

class Failsafe {
 public:
  static constexpr uint8_t ENTRIES = 16;
  static constexpr size_t MAX_CLIENTS = FailsafeSaved::CLIENTS;  // holding entries or reports at once
  static constexpr uint16_t FAILSAFE_MIN_S = 300, FAILSAFE_DEFAULT_S = 900, FAILSAFE_MAX_S = 7200;
  static constexpr uint64_t SAVE_EVERY_US = 600000000;  // what nobody waits for, at most this often
  static constexpr uint64_t SAVE_AGAIN_US = 10000000;   // after it couldn't be; and to read it again
  // How long after the pump has answered a write, or that was given up on, it may still show what was
  // there before. Not measured yet: taken to be long.
  static constexpr uint64_t SHOWS_US = 10000000;
  // How soon a block is looked at again: at first, and at most. Twice as long after each time.
  static constexpr uint64_t RELEASE_AGAIN_US = SHOWS_US, RELEASE_AGAIN_MOST_US = 900000000;
  // Of how many registers it is kept what was learned until it can be read what entries there are.
  // Past that, nothing is taken for a client's.
  static constexpr size_t MEANWHILE = 256;
  static constexpr uint64_t REPORT_KEPT_US = 30ull * 24 * 3600 * 1000000;  // unacknowledged, then dropped
  // How long an entry is tried, reading again as often as that takes.
  static constexpr uint64_t TRIGGER_US = 60000000;
  // From when the pump is asked what the register holds until it is sent the write that rests on
  // its answer, at most. A change at the pump's own display in between can't be seen, so it is
  // kept short.
  static constexpr uint64_t WITHIN_US = 5000000;
  static constexpr uint32_t FIRST_ID = 0x80000000;  // its own request ids, apart from any client's

  struct Client {
    uint64_t failsafe_us{uint64_t(FAILSAFE_DEFAULT_S) * 1000000};
    uint64_t heard_us{0};
    std::map<uint8_t, FailsafeEntry> armed;
    std::map<uint8_t, FailsafeOutcome> triggered;

    bool holds() const {
      return !armed.empty() || !triggered.empty();
    }
  };

  // An answer that waits until what it says is kept, and who asked. What was there before is
  // restored if it can't be.
  struct Awaiting {
    enum class What : uint8_t { ARMED, ACKNOWLEDGED, GRANTED };
    What what;
    uint64_t asker;
    ClientId client;
    Message answer;                         // none for a grant: the caller's WELCOME says it
    std::optional<FailsafeEntry> entry;     // with ARMED: armed before
    std::optional<FailsafeOutcome> report;  // with ACKNOWLEDGED
    uint64_t failsafe_us;                   // with GRANTED
  };

  struct Grant {
    uint8_t entries;
    bool waits;  // it is to be told only once `saved` hands it back
  };

  // The client a request's owner is a session of; nullptr if it has said none.
  using Whose = std::function<const ClientId *(const void *owner)>;

  Failsafe(Engine &engine, uint64_t now_us, FailsafeHooks hooks = {}, Whose whose = {});

  // --- the client ---

  // What is kept is known to be just what is held here.
  bool established() const {
    return !hooks_.save || (!unread_ && !dirty_ && !handed_);
  }
  // Something was learned from what the pump said a register holds, and isn't kept yet: nobody is
  // to be told what it said before that.
  bool learned() const {
    return learned_;
  }

  // What is granted to a session of `client`, with the timeout `failsafe_s` then says; nullopt when
  // the gateway already holds entries for as many other clients as it can, or can't read what it
  // keeps. Granted only once what is held is known to be kept, and else not at all.
  std::optional<Grant> grant(const ClientId &client, uint32_t asked_s, uint32_t asked_entries, uint64_t asker,
                             uint64_t now_us);
  uint16_t failsafe_s(const ClientId &client) const;
  // What is held for `client`: entries armed, and reports not acknowledged. One that has both is
  // counted as reported, and one being triggered as neither.
  std::pair<size_t, size_t> counts(const ClientId &client) const;
  // A session of `client` spoke: its fail-safe timeout starts again, and its entries are its own to
  // restore. No more of them is triggered, nor one again. One being triggered now is finished, unless
  // it is a block, and the pump hasn't taken its release.
  void heard(const ClientId &client, uint64_t now_us);
  // The answer, or nullopt where it waits until what it says is kept (`saved`). `asker` is
  // the caller's, handed back with the answer.
  std::optional<Message> arm(const ClientId &client, const Message &msg, uint8_t entries, uint16_t failsafe_s,
                             uint64_t asker, uint64_t now_us);
  std::optional<Message> disarm(const ClientId &client, uint8_t entry, uint32_t id, uint64_t asker, uint64_t now_us);
  std::optional<Message> ack_triggered(const ClientId &client, uint8_t entry, uint32_t id, uint64_t asker,
                                       uint64_t now_us);
  // What was handed to `save` is written (or, `ok` false, couldn't be): what waits for it.
  std::vector<Awaiting> saved(bool ok);
  // The gateway is stopping: an entry being triggered is armed again, and what is armed is
  // kept, so a restart triggers it.
  void stop(uint64_t now_us);
  // A TRIGGERED report for each of `client`'s entries triggered and not acknowledged, in entry order.
  std::vector<Message> reports(const ClientId &client, uint64_t now_us) const;
  // The entries that triggered since this was last asked, each with its client: told to its
  // sessions at once, as one may be back while an entry was under way.
  std::vector<std::pair<ClientId, Message>> just_triggered(uint64_t now_us);

  // --- triggering ---

  void tick(uint64_t now_us);
  // A fate or an answer for one of its own requests.
  void on_message(const Message &message, uint64_t now_us);
  void save(uint64_t now_us);

  const std::map<ClientId, Client> &clients() const {
    return clients_;
  }

 private:
  enum class Step : uint8_t { READ, WRITE };

  static ArmRefusal refusal_(const Message &msg, uint8_t entries);
  bool being_triggered_(const ClientId &client, uint8_t entry) const;
  void hand_over_(const ClientId &client, Client &known, uint64_t now_us);
  void withdraw_();
  void now_written_(uint64_t now_us, bool over);
  void now_shows_(uint64_t now_us);
  bool may_not_show_(uint16_t reg) const;
  void read_there_(FailsafeEntry &entry) const;
  // From when on also what the pump had taken right before the start can't but show.
  uint64_t all_shows_us_() const {
    return started_us_ + Engine::DEFAULT_ANSWER_TIMEOUT_US + SHOWS_US;
  }
  void unanswered_(const FailsafeEntry &entry, uint64_t now_us);
  void again_(uint64_t now_us);
  Meanwhile *meanwhile_of_(uint16_t reg);
  bool caught_up_(FailsafeEntry &entry) const;
  ArmRefusal triggered_refusal_(const ClientId &client, uint8_t entry) const;
  static Message armed_answer_(uint8_t entry, ArmResult result, uint32_t id, ArmRefusal detail = ArmRefusal::NONE);
  bool occupies_(const ClientId &client) const;
  size_t holding_(const ClientId &client) const;
  void forget_(uint64_t now_us);
  void next_(uint64_t now_us);
  void read_(uint64_t now_us);
  void passed_(const Passed &write);
  void remember_(const Passed &write);
  void seen_(const Stated &stated);
  bool now_known_(const std::function<void(const ClientId &, FailsafeEntry &)> &now);
  std::optional<Message> once_kept_(Awaiting waiting, uint64_t now_us);
  void request_(uint8_t token, std::vector<uint8_t> frame, Step step, uint64_t ttl_us, uint64_t now_us);
  void done_(const FailsafeOutcome &outcome, uint64_t now_us);
  void load_(uint64_t now_us);
  bool take_(const FailsafeSaved &saved, uint64_t now_us);
  void log_(const std::string &text) const;

  Engine &engine_;
  FailsafeHooks hooks_;
  Whose whose_;
  std::map<ClientId, Client> clients_;
  std::deque<std::pair<ClientId, FailsafeEntry>> queue_;
  std::optional<std::pair<ClientId, FailsafeEntry>> current_;
  std::optional<std::pair<uint32_t, Step>> pending_;  // the request in flight for the current entry
  std::vector<std::pair<ClientId, FailsafeOutcome>> just_triggered_;
  std::vector<Awaiting> awaiting_;
  uint32_t next_id_{FIRST_ID};
  uint64_t until_us_{0};                 // when the current entry is given up on
  uint64_t asked_us_{0};                 // when the pump was asked for its latest reading
  bool disturbed_{false};                // another write to its register has passed through since
  std::map<uint16_t, uint64_t> others_;  // when someone else's last write to each was over, if lately
  bool dirty_{false};                    // what is kept may differ from what is held here
  bool handed_{false};                   // handed to `save`, and not said to be written yet
  bool failed_{false};                   // the latest save did
  bool unread_{false};                   // what is kept couldn't be read
  bool learned_{false};
  bool news_{false};                         // a release was handed over: that is to be kept at once
  std::map<uint16_t, Meanwhile> meanwhile_;  // while `unread_`, by register
  bool missed_{false};                       // and there were more than are kept
  uint64_t started_us_;
  uint64_t saved_us_;
  uint64_t read_us_;  // when it was tried last to read what is kept
};

}  // namespace tgw
}  // namespace nibegw
}  // namespace esphome
