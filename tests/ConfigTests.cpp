#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <iostream>
#include <string>

#include "../2026Patch/src/RR/Config.h"

namespace {
    int failures = 0;

    void Check(bool condition, const std::string& name) {
        if (condition) {
            return;
        }
        ++failures;
        std::cerr << "FAIL: " << name << '\n';
    }

    void CheckParse(const std::string& input, bool expectedValid, int expectedValue,
                    const std::string& name) {
        int value = 12345;
        const bool valid = RR::Config::ParseFramesPerSecond(input, value);
        Check(valid == expectedValid, name + ": validity");
        if (expectedValid) {
            Check(value == expectedValue, name + ": value");
        } else {
            Check(value == 12345, name + ": value unchanged on rejection");
        }
    }
}

int main() {
    CheckParse("", true, 0, "absent or blank");
    CheckParse("   \t\r\n", true, 0, "whitespace blank");
    CheckParse("0", true, 0, "zero");
    CheckParse("1", true, 1, "one");
    CheckParse("01", true, 1, "leading zero");
    CheckParse("30", true, 30, "middle");
    CheckParse("60", true, 60, "maximum");
    CheckParse(" 42 ", true, 42, "surrounding whitespace");
    CheckParse("\t3\r\n", true, 3, "CRLF whitespace");

    CheckParse("banana", false, 0, "non-numeric");
    CheckParse("1x", false, 0, "numeric prefix with garbage");
    CheckParse("x1", false, 0, "numeric suffix with garbage");
    CheckParse("1.5", false, 0, "decimal");
    CheckParse("1.5x", false, 0, "malformed decimal");
    CheckParse("+1", false, 0, "plus sign");
    CheckParse("-1", false, 0, "negative");
    CheckParse("61", false, 0, "above maximum");
    CheckParse("999999999999999999999999", false, 0, "overflow");
    CheckParse("1 2", false, 0, "two integers");
    CheckParse(std::string("1\0x", 3), false, 0, "embedded NUL");

    if (failures) {
        std::cerr << failures << " checks failed\n";
        return 1;
    }
    std::cout << "Config tests passed\n";
    return 0;
}
