// SPDX-License-Identifier: Apache-2.0
// class_evidence and discovery fixture: a stripped Thumb shared library whose virtual methods are reached only
// through vtables. Their slots carry the Thumb bit, and the loader knows no Thumb code beyond the one exported
// function. Shape's destructor, defined out of line, makes this file emit Shape's vtable, whose `area` slot is a
// relocation to __cxa_pure_virtual (zero in the file): its `sides` and `scaled` slots follow that refused word.
struct Shape {
    virtual ~Shape();
    virtual int area() const = 0;
    virtual int sides() const { return 0; }
    virtual int scaled(int by) const { return area() * by + sides(); }
};

Shape::~Shape() {}

struct Square : Shape {
    int edge = 3;
    int area() const override { return edge * edge; }
    int sides() const override { return 4; }
};

struct Triangle : Shape {
    int base = 4;
    int height = 5;
    int area() const override { return base * height / 2; }
    int sides() const override { return 3; }
    int scaled(int by) const override { return area() * by * 2; }
};

extern "C" __attribute__((visibility("default"))) int shapes(int which, int by) {
    static Square square;
    static Triangle triangle;
    const Shape *shape = which ? static_cast<const Shape *>(&square) : &triangle;
    return shape->scaled(by);
}
