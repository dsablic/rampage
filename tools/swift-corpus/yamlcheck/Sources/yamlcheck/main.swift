// SPDX-License-Identifier: Apache-2.0
// Reads YAML documents, counts keys per mapping in insertion order, and round-trips Codable records.
import Collections
import Foundation
import Yams

struct Record: Codable, Hashable {
    var name: String
    var tags: [String]
    var weight: Double?
}

final class KeyCounter {
    private(set) var counts = OrderedDictionary<String, Int>()
    private var pending = Deque<Node>()

    func visit(_ root: Node) {
        pending.append(root)
        while let node = pending.popFirst() {
            switch node {
            case .mapping(let mapping):
                for (key, value) in mapping {
                    counts[key.string ?? "?", default: 0] += 1
                    pending.append(value)
                }
            case .sequence(let sequence):
                pending.append(contentsOf: sequence)
            default:
                break
            }
        }
    }
}

enum Mode: String { case count, roundTrip = "round-trip" }

let arguments = CommandLine.arguments.dropFirst()
let mode = arguments.first.flatMap(Mode.init(rawValue:)) ?? .count
let text = (try? String(contentsOfFile: arguments.dropFirst().first ?? "/dev/stdin", encoding: .utf8)) ?? ""
switch mode {
case .count:
    let counter = KeyCounter()
    for document in try load_all(yaml: text) {
        if let node = try Yams.compose(yaml: YAMLEncoder().encode(String(describing: document))) { counter.visit(node) }
    }
    var seen = OrderedSet<String>()
    for (key, count) in counter.counts where seen.append(key).inserted { print(key, count) }
case .roundTrip:
    let records = try YAMLDecoder().decode([Record].self, from: text)
    let unique = Set(records)
    print(try YAMLEncoder().encode(Array(unique).sorted { $0.name < $1.name }))
    var heap = Heap(records.compactMap(\.weight))
    while let top = heap.popMax() { print(top) }
}
