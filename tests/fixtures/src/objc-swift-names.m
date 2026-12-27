// Classes with the runtime names the Swift compiler gives its own (`_TtC<module><class>`), so the names can be
// tested without Swift code: a class, one nested in it, a subclass, and two private ones of the same name from
// different files, which only their file discriminators tell apart.
#import <Foundation/Foundation.h>

#define RUNTIME_NAME(name) __attribute__((objc_runtime_name(name)))

RUNTIME_NAME("_TtC4Demo4Bird")
@interface Bird : NSObject
- (int)ping;
- (int)twice;
@end
RUNTIME_NAME("_TtC4Demo4Hawk")
@interface Hawk : Bird
- (int)hunt;
@end
RUNTIME_NAME("_TtCC4Demo4Bird4Nest")
@interface Nest : NSObject
+ (int)eggs;
@end
RUNTIME_NAME("_TtC4DemoP33_0123456789ABCDEF0123456789ABCDEF6Helper")
@interface FirstHelper : NSObject
- (int)help;
@end
RUNTIME_NAME("_TtC4DemoP33_FEDCBA9876543210FEDCBA98765432106Helper")
@interface SecondHelper : NSObject
- (int)help;
@end
@interface Bird (Songs)
- (int)sing;
@end

@implementation Bird
- (int)ping {
    return 3;
}
- (int)twice {
    return [self ping] * 2;
}
@end
@implementation Hawk
- (int)hunt {
    return [self twice] + [Nest eggs];
}
@end
@implementation Nest
+ (int)eggs {
    return 5;
}
@end
@implementation FirstHelper
- (int)help {
    return 7;
}
@end
@implementation SecondHelper
- (int)help {
    return 11;
}
@end
@implementation Bird (Songs)
- (int)sing {
    return [self ping] + 1;
}
@end

int main(void) {
    @autoreleasepool {
        Hawk *hawk = [Hawk new];
        return [hawk hunt] + [hawk sing] + [[FirstHelper new] help] + [[SecondHelper new] help];
    }
}
