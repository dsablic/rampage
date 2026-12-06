// SPDX-License-Identifier: Apache-2.0
// MSVC acceptance, source C (docs/plans/2026-12-06-windows-corpus.md, slice 6): a small owned driver for pugixml
// that uses the C++ standard library (strings, vectors, maps, sorting, string streams, exceptions, iostreams).
// It is only compiled and linked, never run, by the acceptance workflow.

#include <algorithm>
#include <cstdio>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "pugixml.hpp"

namespace {

struct Item {
    std::string name;
    double price = 0;
    int count = 0;
};

std::vector<Item> read_items(const pugi::xml_document& document) {
    std::vector<Item> items;
    for (pugi::xml_node node : document.child("inventory").children("item")) {
        Item item;
        item.name = node.attribute("name").as_string();
        item.price = node.attribute("price").as_double();
        item.count = node.attribute("count").as_int();
        if (item.name.empty()) {
            throw std::runtime_error("an item without a name");
        }
        items.push_back(item);
    }
    return items;
}

std::string summary(const std::vector<Item>& items) {
    std::map<char, double> totals;
    for (const Item& item : items) {
        totals[item.name[0]] += item.price * item.count;
    }
    std::ostringstream out;
    for (const auto& [letter, total] : totals) {
        out << letter << ": " << total << '\n';
    }
    return out.str();
}

}  // namespace

int main(int argc, char** argv) {
    pugi::xml_document document;
    pugi::xml_parse_result parsed = argc > 1 ? document.load_file(argv[1])
                                             : document.load_string(
                                                   "<inventory><item name='bolt' price='0.25' count='40'/>"
                                                   "<item name='nut' price='0.1' count='75'/>"
                                                   "<item name='washer' price='0.05' count='120'/></inventory>");
    if (!parsed) {
        std::cerr << "parse error: " << parsed.description() << " at " << parsed.offset << '\n';
        return 1;
    }
    try {
        std::vector<Item> items = read_items(document);
        std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) { return a.price < b.price; });
        auto names = std::make_unique<std::vector<std::string>>();
        for (const Item& item : items) {
            names->push_back(item.name);
        }
        std::cout << summary(items);
        for (const std::string& name : *names) {
            std::printf("%s\n", name.c_str());
        }
        pugi::xpath_node_set cheap = document.select_nodes("/inventory/item[@price < 0.2]");
        std::cout << cheap.size() << " cheap items\n";
        document.child("inventory").append_child("item").append_attribute("name") = "spring";
        std::ostringstream saved;
        document.save(saved, "  ");
        std::cout << saved.str().size() << " bytes saved\n";
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 2;
    }
    return 0;
}
