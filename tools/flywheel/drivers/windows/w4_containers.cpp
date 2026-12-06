// Flywheel Windows corpus driver: iostreams, strings, containers and exceptions. Never run; it only has to link.
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

struct Record {
    std::string name;
    double weight;
};

std::vector<Record> parse(std::istream &in) {
    std::vector<Record> records;
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream fields(line);
        Record record;
        if (!(fields >> record.name >> record.weight)) throw std::invalid_argument("bad line: " + line);
        records.push_back(std::move(record));
    }
    return records;
}

std::map<std::string, double> totals(const std::vector<Record> &records) {
    std::map<std::string, double> sums;
    std::unordered_map<std::string, int> counts;
    for (const auto &record : records) {
        sums[record.name] += record.weight;
        ++counts[record.name];
    }
    for (auto &[name, sum] : sums) sum /= counts.at(name);
    return sums;
}

std::wstring widen(const std::string &text) { return std::wstring(text.begin(), text.end()); }

}  // namespace

int main(int argc, char **argv) {
    try {
        std::ifstream file(argc > 1 ? argv[1] : "input.txt");
        auto records = file ? parse(file) : std::vector<Record>{{"a", 1.0}, {"b", 2.5}};
        std::sort(records.begin(), records.end(), [](const Record &a, const Record &b) { return a.weight < b.weight; });
        auto sums = totals(records);
        std::ostringstream report;
        report << std::fixed << std::setprecision(3);
        for (const auto &[name, average] : sums) report << std::setw(12) << name << ' ' << average << '\n';
        std::cout << report.str() << std::flush;
        std::wcout << widen(records.front().name) << L'\n';
        auto shared = std::make_shared<std::vector<int>>(10, 7);
        std::unique_ptr<std::string> text = std::make_unique<std::string>(std::to_string(shared->size()));
        std::cerr << *text << ' ' << std::stoi(*text) + std::stod("2.5") << std::endl;
        if (argc > 2) throw std::runtime_error(argv[2]);
    } catch (const std::exception &error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
