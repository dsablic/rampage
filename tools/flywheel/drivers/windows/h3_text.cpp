// Flywheel Windows corpus held-out driver: C++ text processing, locales, files, threads and exceptions. Only the
// held-out and final splits link it. Never run; it only has to link.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <fstream>
#include <functional>
#include <iostream>
#include <list>
#include <locale>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

namespace {

class WordQueue {
public:
    void push(std::string word) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            words_.push_back(std::move(word));
        }
        ready_.notify_one();
    }

    bool pop(std::string &word) {
        std::unique_lock<std::mutex> lock(mutex_);
        if (!ready_.wait_for(lock, std::chrono::milliseconds(50), [this] { return !words_.empty(); })) return false;
        word = std::move(words_.front());
        words_.pop_front();
        return true;
    }

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::string> words_;
};

std::vector<std::string> split_words(const std::string &text, const std::locale &locale) {
    std::vector<std::string> words;
    std::string word;
    for (char c : text) {
        if (std::isalnum(c, locale)) {
            word.push_back(std::tolower(c, locale));
        } else if (!word.empty()) {
            words.push_back(word);
            word.clear();
        }
    }
    if (!word.empty()) words.push_back(word);
    return words;
}

std::set<std::string> count_unique(const std::vector<std::string> &words) {
    WordQueue queue;
    std::atomic<int> seen{0};
    std::set<std::string> unique;
    std::mutex guard;
    std::thread consumer([&] {
        std::string word;
        while (queue.pop(word)) {
            std::lock_guard<std::mutex> lock(guard);
            unique.insert(word);
            ++seen;
        }
    });
    for (const auto &word : words) queue.push(word);
    consumer.join();
    if (seen.load() != static_cast<int>(words.size())) throw std::logic_error("lost words");
    return unique;
}

std::string read_all(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::system_error(std::make_error_code(std::errc::no_such_file_or_directory), path);
    std::ostringstream text;
    text << in.rdbuf();
    return text.str();
}

}  // namespace

int main(int argc, char **argv) {
    std::function<std::string()> source = [&] {
        return argc > 1 ? read_all(argv[1]) : std::string("The quick brown fox; the lazy dog, 42 times.");
    };
    try {
        std::locale classic = std::locale::classic();
        auto words = split_words(source(), classic);
        auto unique = count_unique(words);
        std::list<std::string> ordered(unique.begin(), unique.end());
        ordered.sort([](const std::string &a, const std::string &b) { return a.size() < b.size() || (a.size() == b.size() && a < b); });
        std::wostringstream wide;
        wide.imbue(classic);
        for (const auto &word : ordered) wide << std::wstring(word.begin(), word.end()) << L' ';
        std::wcout << wide.str() << std::endl;
        std::ofstream out(argc > 2 ? argv[2] : "words.txt");
        out << ordered.size() << ' ' << std::hex << std::showbase << words.size() << '\n';
        std::cout << std::string(10, '=') << ' ' << std::to_string(words.size() * 1.5) << ' '
                  << std::stoul(argc > 3 ? argv[3] : "17") << std::endl;
        auto longest = std::max_element(words.begin(), words.end(),
                                        [](const std::string &a, const std::string &b) { return a.size() < b.size(); });
        if (longest == words.end()) throw std::out_of_range("no words");
        std::printf("%s\n", longest->substr(0, 8).c_str());
    } catch (const std::system_error &error) {
        std::cerr << "system: " << error.code().value() << ' ' << error.what() << '\n';
        return 2;
    } catch (const std::exception &error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
