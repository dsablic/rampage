// Flywheel Windows corpus driver: threads, synchronisation, chrono, random and dynamic allocation. Never run; it
// only has to link.
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <future>
#include <mutex>
#include <new>
#include <queue>
#include <random>
#include <thread>
#include <typeinfo>
#include <vector>

namespace {

class Shape {
public:
    virtual ~Shape() = default;
    virtual double area() const = 0;
};

class Square final : public Shape {
public:
    explicit Square(double side) : side_(side) {}
    double area() const override { return side_ * side_; }

private:
    double side_;
};

class Queue {
public:
    void push(int value) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            items_.push(value);
        }
        ready_.notify_one();
    }

    int pop() {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait(lock, [this] { return !items_.empty(); });
        int value = items_.front();
        items_.pop();
        return value;
    }

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::queue<int> items_;
};

}  // namespace

int main(int argc, char **) {
    std::mt19937_64 engine(static_cast<unsigned long long>(argc));
    std::uniform_int_distribution<int> pick(1, 100);
    Queue queue;
    std::atomic<long> sum{0};
    std::vector<std::thread> workers;
    for (int i = 0; i < 4; ++i)
        workers.emplace_back([&] {
            for (int j = 0; j < 8; ++j) sum += queue.pop();
        });
    for (int i = 0; i < 32; ++i) queue.push(pick(engine));
    for (auto &worker : workers) worker.join();
    auto started = std::chrono::steady_clock::now();
    std::future<double> area = std::async(std::launch::async, [] {
        std::unique_ptr<Shape> shape(new (std::nothrow) Square(3.0));
        return shape ? shape->area() : 0.0;
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started);
    std::function<int(int)> twice = [](int x) { return 2 * x; };
    Square probe(1.0);
    const Shape &shape = probe;
    std::printf("%ld %f %lld %d %s\n", sum.load(), area.get(), static_cast<long long>(elapsed.count()), twice(argc),
                typeid(shape).name());
    try {
        std::vector<int> big;
        big.reserve(static_cast<size_t>(-1) / 8);
    } catch (const std::bad_alloc &) {
        return 2;
    }
    return 0;
}
