// SPDX-License-Identifier: Apache-2.0
// FH4 dev corpus program (docs/plans/2026-12-05-msvc-fh4.md): clang-cl compiles it with FH3 tables; the static
// C++ runtime it links (cl.exe-built) brings FH4 ones.
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <locale>
#include <regex>
#include <stdexcept>
#include <thread>
#include <mutex>
#include <future>
#include <filesystem>
int main(int argc, char **argv) {
    std::map<std::string, int> counts;
    std::vector<std::string> words;
    for (int i = 1; i < argc; ++i) words.emplace_back(argv[i]);
    try {
        std::regex re("[a-z]+");
        for (auto &w : words) if (std::regex_match(w, re)) counts[w]++;
        std::ostringstream out;
        out.imbue(std::locale(""));
        for (auto &[k, v] : counts) out << k << '=' << v << '\n';
        std::cout << out.str();
        auto f = std::async(std::launch::async, [] { return std::filesystem::current_path().string(); });
        std::cout << f.get() << std::endl;
        std::mutex m; std::lock_guard<std::mutex> g(m);
        if (argc > 5) throw std::runtime_error("too many");
    } catch (const std::regex_error &e) { std::cerr << e.what(); return 2; }
    catch (const std::exception &e) { std::cerr << e.what(); return 1; }
    return 0;
}
