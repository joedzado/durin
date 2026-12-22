// install.sh, run for real in a throwaway home and folder where every command that touches the system
// (launchctl, systemctl, revet, curl, git) is a stub that only writes down how it was called.
#include <catch2/catch_test_macros.hpp>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;

auto read_file(const fs::path& p) -> std::string {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream out;
    out << in.rdbuf();
    return out.str();
}

auto shq(std::string_view s) -> std::string {
    std::string out = "'";
    for (const char c : s) out += c == '\'' ? std::string("'\\''") : std::string(1, c);
    return out + "'";
}

struct Install {
    fs::path root, home, dir;
    explicit Install(const std::string& folder, const std::string& os, bool has_revet = true) {
        char tmp[] = "/tmp/durin_install_XXXXXX";
        REQUIRE(mkdtemp(tmp) != nullptr);
        root = fs::canonical(tmp);
        home = root / "home";
        dir = root / folder;
        const auto stubs = home / ".revet/current"; // install.sh puts this first in PATH
        fs::create_directories(stubs);
        fs::create_directories(dir / "docs");
        const auto repo = fs::path(__FILE__).parent_path().parent_path();
        fs::copy_file(repo / "install.sh", dir / "install.sh");
        fs::copy_file(repo / "docs/proxies.md", dir / "docs/proxies.md");
        stub(dir / "durin", "echo https://auth.example.test/#invite=x");
        const std::string note = "echo \"$(basename \"$0\") $*\" >>" + shq((root / "calls").string()) + "\n";
        for (const char* c : {"launchctl", "systemctl", "loginctl", "revet", "curl", "brew", "sudo"}) stub(stubs / c, note);
        stub(stubs / "sleep", "");
        stub(stubs / "uname", "echo " + os);
        // A checkout leaves Revet's two install scripts in the folder git was told to work in.
        stub(stubs / "git", note + R"(d=.
[ "$1" = -C ] && d="$2"
case "$*" in
    *checkout*) mkdir -p "$d/scripts"; for s in install_deps install_local; do echo "echo ran $s >>)" + shq((root / "calls").string()) +
                                       R"(" >"$d/scripts/$s.sh"; done ;;
    *rev-parse*) echo "${FAKE_HEAD:-$(sed -n 's/^REVET_COMMIT="\{0,1\}\([0-9a-f]*\).*/\1/p' install.sh)}" ;;
esac)");
        if (has_revet) {
            fs::create_directories(stubs / "include/revet/auth");
            std::ofstream(stubs / "include/revet/auth/passkeys.hpp") << "class Expect\n";
        }
    }
    ~Install() {
        std::error_code ec;
        fs::remove_all(root, ec);
    }
    Install(const Install&) = delete;
    auto operator=(const Install&) -> Install& = delete;

    static void stub(const fs::path& p, const std::string& body) {
        std::ofstream(p) << "#!/bin/bash\n" << body << "\n";
        fs::permissions(p, fs::perms::owner_all);
    }
    // Its exit status; what it printed is in output().
    auto run(const std::string& args, const std::string& env = "") -> int {
        const auto cmd = "env -i HOME=" + shq(home.string()) + " PATH=" + shq((home / ".revet/current").string() + ":/usr/bin:/bin") + " " + env +
                         " /bin/bash " + shq((dir / "install.sh").string()) + " " + args + " >" + shq((root / "out").string()) + " 2>&1";
        const int st = std::system(cmd.c_str());
        return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    }
    [[nodiscard]] auto output() const -> std::string { return read_file(root / "out"); }
    [[nodiscard]] auto calls() const -> std::string { return read_file(root / "calls"); }
};

} // namespace

TEST_CASE("install.sh refuses a port that is not 1 to 65535, before it does anything") {
    for (const std::string bad : {"0", "65536", "99999999999999999999", "-1", "80x", "3130;id", "3130/g;s/a/b", " ", "0x50", "$'3130\\n1'"}) {
        CAPTURE(bad);
        Install i("durin", "Darwin");
        CHECK(i.run("auth.example.test caddy", "DURIN_PORT=" + (bad.starts_with("$") ? "\"$(printf '3130\\n1')\"" : shq(bad))) != 0);
        CHECK(i.output().contains("port"));
        CHECK(i.calls().empty());
        CHECK_FALSE(fs::exists(i.dir / ".env.local"));
    }
    // One written into the settings by hand is checked too.
    Install i("durin", "Darwin");
    std::ofstream(i.dir / ".env.local") << "DURIN_AUTH_HOST=auth.example.test\nDURIN_PORT=70000\n";
    CHECK(i.run("") != 0);
    CHECK(i.calls().empty());
    for (const std::string good : {"1", "3130", "65535"}) {
        CAPTURE(good);
        Install ok("durin", "Darwin");
        CHECK(ok.run("auth.example.test caddy", "DURIN_PORT=" + good) == 0);
        CHECK(read_file(ok.dir / ".env.local").contains("DURIN_PORT=" + good + "\n"));
    }
}

TEST_CASE("install.sh writes a service file that names the folder exactly, whatever is in its name") {
    const std::string folder = "a & b <c> \"d\" 100% $HOME";
    SECTION("macOS") {
        Install i(folder, "Darwin");
        const int st = i.run("auth.example.test caddy");
        CAPTURE(i.output());
        REQUIRE(st == 0);
        const auto plist = read_file(i.home / "Library/LaunchAgents/durin.plist");
        CHECK(plist.contains("/a &amp; b &lt;c&gt; \"d\" 100% $HOME/durin</string>"));
        CHECK(plist.contains("/a &amp; b &lt;c&gt; \"d\" 100% $HOME/durin.log</string>"));
        if (fs::exists("/usr/bin/plutil")) { // the system's own reader gets the path back
            const auto out = i.root / "path";
            REQUIRE(std::system(("/usr/bin/plutil -extract ProgramArguments.0 raw -o " + shq(out.string()) + " " +
                                 shq((i.home / "Library/LaunchAgents/durin.plist").string()))
                                    .c_str()) == 0);
            auto got = read_file(out);
            while (got.ends_with('\n')) got.pop_back();
            CHECK(got == (i.dir / "durin").string());
        }
        CHECK(i.calls().contains("launchctl bootstrap"));
    }
    SECTION("Linux") {
        Install i(folder, "Linux");
        const int st = i.run("auth.example.test caddy");
        CAPTURE(i.output());
        REQUIRE(st == 0);
        // systemd: % is doubled, " and \ take a backslash; $ is plain in the program's own path.
        const auto unit = read_file(i.home / ".config/systemd/user/durin.service");
        CHECK(unit.contains("ExecStart=\"" + i.root.string() + "/a & b <c> \\\"d\\\" 100%% $HOME/durin\"\n"));
    }
    SECTION("a line break is refused") {
        Install i("a\nExecStartPre=b", "Linux");
        CHECK(i.run("auth.example.test caddy") != 0);
        CHECK(i.calls().empty());
    }
}

TEST_CASE("install.sh installs one exact Revet commit, and runs nothing from any other") {
    const auto script = read_file(fs::path(__FILE__).parent_path().parent_path() / "install.sh");
    CHECK_FALSE(script.contains("| bash"));
    {
        Install i("durin", "Darwin", false);
        const int st = i.run("auth.example.test caddy");
        CAPTURE(i.output());
        CHECK(st == 0);
        const auto calls = i.calls();
        CAPTURE(calls);
        const auto at = script.find("REVET_COMMIT=");
        REQUIRE(at != std::string::npos);
        const auto commit = script.substr(script.find_first_of("0123456789abcdef", at + 13), 40);
        CHECK(commit.find_first_not_of("0123456789abcdef") == std::string::npos);
        CHECK(calls.contains("fetch"));
        CHECK(calls.contains(commit));
        CHECK(calls.contains("ran install_deps"));
        CHECK(calls.contains("ran install_local"));
    }
    Install i("durin", "Darwin", false);
    CHECK(i.run("auth.example.test caddy", "FAKE_HEAD=" + std::string(40, '0')) != 0);
    CHECK_FALSE(i.calls().contains("ran install"));
}
