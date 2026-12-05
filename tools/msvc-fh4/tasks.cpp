// SPDX-License-Identifier: Apache-2.0
// FH4 dev corpus program (docs/plans/2026-12-05-msvc-fh4.md): clang-cl compiles it with FH3 tables; the static
// C++ runtime it links (cl.exe-built) brings FH4 ones.
#include <ppltasks.h>
#include <ppl.h>
#include <concurrent_vector.h>
#include <agents.h>
#include <iostream>
#include <string>
using namespace concurrency;
int main(int argc, char **) {
    concurrent_vector<int> v;
    parallel_for(0, 1000, [&](int i) { v.push_back(i * argc); });
    cancellation_token_source cts;
    auto t = create_task([] { return std::string("x"); }, cts.get_token()).then([](std::string s) { return s.size(); });
    try {
        if (argc > 3) cts.cancel();
        std::cout << t.get() << v.size() << std::endl;
    } catch (const task_canceled &) { return 3; }
    unbounded_buffer<int> buffer;
    send(buffer, 42);
    std::cout << receive(buffer) << std::endl;
    return 0;
}
