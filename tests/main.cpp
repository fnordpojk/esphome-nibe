#include "test.h"

#include <cstring>

namespace test {

static int failures = 0;
static const char *current = "";
static bool broken = false;
static int shown = 0;  // checks that failed in the present one, where it is known to be broken

std::vector<Case> &cases() {
  static std::vector<Case> all;
  return all;
}

void fail(const char *file, int line, const std::string &what) {
  if (broken) {
    shown++;
    return;
  }
  failures++;
  std::printf("FAIL %s (%s:%d): %s\n", current, file, line, what.c_str());
}

std::string hex(const std::vector<uint8_t> &data) {
  static const char DIGITS[] = "0123456789abcdef";
  std::string out;
  for (auto b : data) {
    out += DIGITS[b >> 4];
    out += DIGITS[b & 0x0F];
  }
  return out;
}

std::vector<uint8_t> unhex(const std::string &text) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < text.size(); i += 2)
    out.push_back(std::stoi(text.substr(i, 2), nullptr, 16));
  return out;
}

}  // namespace test

// With "release", a known defect fails the run too.
int main(int argc, char **argv) {
  int known = 0;
  for (const auto &c : test::cases()) {
    test::current = c.name;
    test::broken = c.broken;
    test::shown = 0;
    c.fn();
    test::broken = false;
    if (!c.broken)
      continue;
    known++;
    if (test::shown == 0)
      test::fail(__FILE__, __LINE__, "it holds now: make it a TEST");
  }
  std::printf("%zu tests, %d failures\n", test::cases().size(), test::failures);
  std::printf("%d known defects\n", known);
  bool release = argc > 1 && std::strcmp(argv[1], "release") == 0;
  return test::failures == 0 && !(release && known > 0) ? 0 : 1;
}
