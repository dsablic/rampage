// Objective-C receivers whose class comes from a declaration or through memory: instance variables, properties,
// constant objects, framework methods, functions of the program, block captures and stack slots; and beside each kind
// one that only seems to have a known class. What every send must be reported as is in
// crates/rampage-analysis/tests/objc_dispatch.rs.
#import <Foundation/Foundation.h>

#define APART __attribute__((noinline))
#define PLAIN __attribute__((noinline, optnone))

@protocol Ignitable
- (int)ignite;
@end

@interface Engine : NSObject <Ignitable>
- (int)ignite;
- (int)power;
@end
@implementation Engine
- (int)ignite {
    return 1;
}
- (int)power {
    return 100;
}
@end

@interface Turbo : Engine
@end
@implementation Turbo
- (int)power {
    return 200;
}
@end

@interface Radio : NSObject <Ignitable>
- (int)ignite;
@end
@implementation Radio
- (int)ignite {
    return 2;
}
@end

@interface NSString (Loud)
- (NSString *)loud;
@end
@implementation NSString (Loud)
- (NSString *)loud {
    return self;
}
@end

@interface NSObject (Tagged)
- (int)tagged;
@end
@implementation NSObject (Tagged)
- (int)tagged {
    return 3;
}
@end

@interface Car : NSObject {
@public
    Engine *_engine;
    id _anything;
    id<Ignitable> _part;
    NSMutableArray<NSString *> *_log;
}
@property(nonatomic, strong) Radio *radio;
@property(nonatomic, strong, getter=isSpare) Engine *spare;
@property(nonatomic, strong) id<Ignitable> extra;
@end

// The offsets of a subclass's own variables are only known when it loads.
@interface Truck : Car {
    Engine *_second;
}
@end

APART int consume(id object) {
    return object != nil;
}
APART void exchange(__strong id *slot) {
    *slot = [Radio new];
}
APART void run(dispatch_block_t block) {
    block();
}

@implementation Car
- (int)drive {
    return [_engine ignite] + [_engine power];
}
- (int)guess {
    return [_anything ignite] + [_part ignite];
}
- (void)note {
    [_log addObject:@"drove"];
}
- (int)listen {
    return [self.radio ignite] + [self.isSpare ignite] + [self.extra ignite];
}
- (Engine *)takeEngine {
    return _engine;
}
- (id)either:(BOOL)first {
    return first ? (id)_engine : (id)_radio;
}
- (int)takes {
    return [[self takeEngine] ignite] + [[self either:_log == nil] ignite];
}
- (void)later {
    Engine *engine = [Engine new];
    __weak Car *weak = self;
    __block id changed = engine;
    run(^{
        [engine ignite];
        [[weak radio] ignite];
        changed = [Radio new];
    });
    [changed ignite];
}
@end

@implementation Truck
- (int)drive {
    return [_second ignite];
}
@end

APART id make_engine(void) {
    return [Engine new];
}
APART id make_part(int kind) {
    if (kind == 0) {
        return [Engine new];
    }
    return [Radio new];
}

APART int made(int kind) {
    Engine *maybe = nil;
    if (kind > 1) {
        maybe = [Engine new];
        consume(maybe);
    }
    return [make_engine() ignite] + [make_part(kind) ignite] + [maybe ignite];
}

PLAIN int spilled(void) {
    Engine *engine = [Engine new];
    Radio *radio = [Radio new];
    id replaced = [Engine new];
    consume(engine);
    int before = [replaced ignite];
    exchange(&replaced);
    return before + [replaced ignite] + [engine ignite] + [radio ignite];
}

APART int framework(void) {
    NSMutableString *text = [NSMutableString string];
    [text loud];
    [@"constant" loud];
    [@7 tagged];
    [[[NSBundle mainBundle] bundlePath] loud];
    [[NSPersonNameComponents new] tagged];
    int total = 0;
    NSArray *parts = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:text error:nil];
    for (NSString *part in parts) {
        total += [part length] + [text length];
    }
    return total;
}

int main(void) {
    @autoreleasepool {
        Car *car = [Truck new];
        [car later];
        return [car drive] + [car guess] + [car listen] + [car takes] + made(2) + spilled() + framework();
    }
}
