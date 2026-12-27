//! The classes of objects that declarations give: properties and instance variables in the binary's own class
//! metadata, constant objects, and well-known framework methods.

use std::collections::HashMap;

use rampage_loaders::objc::ObjcProperty;

use super::Interner;

/// The class in the type encoding of an object pointer, `@"NSString"` or `@"NSView<Drawing>"`. `None` for `id`, one
/// known only by protocols, and an `NSObject` with protocols, whose own class says nothing of what it answers.
pub(super) fn object_class(encoding: &str) -> Option<&str> {
    let name = encoding.strip_prefix("@\"")?.strip_suffix('"')?;
    let (class, protocols) = name.split_once('<').map_or((name, false), |(class, _)| (class, true));
    (!class.is_empty() && !(protocols && class == "NSObject")).then_some(class)
}

/// The getter of a property that holds an object, and the object's class. The attributes are
/// `T@"NSString",R,GgetterName,V_ivar`; a comma ends the type, which no class name holds.
pub(super) fn getter(property: &ObjcProperty) -> Option<(&str, &str)> {
    let mut attributes = property.attributes.as_deref()?.split(',');
    let class = object_class(attributes.next()?.strip_prefix('T')?)?;
    let getter = attributes.find_map(|attribute| attribute.strip_prefix('G'));
    Some((getter.unwrap_or(&property.name), class))
}

/// The class of the constant objects the compiler puts in a section.
pub(super) fn constant_class(section: &str) -> Option<&'static str> {
    Some(match section {
        "__cfstring" => "NSString",
        "__objc_intobj" | "__objc_floatobj" | "__objc_doubleobj" => "NSNumber",
        "__objc_arrayobj" => "NSArray",
        "__objc_dictobj" => "NSDictionary",
        "__objc_dateobj" => "NSDate",
        _ => return None,
    })
}

/// The arguments of a send, by position, that point at memory of a known size for the method to write: the state and
/// buffer of a `for ... in` loop, for which clang makes room for 16 objects, and an `NSError **`.
pub(super) fn written(selector: &str) -> Vec<(usize, u64)> {
    if selector == "countByEnumeratingWithState:objects:count:" {
        return vec![(2, 64), (3, 128)];
    }
    let error = selector.ends_with("rror:") && !selector.ends_with("WithError:");
    let position = 1 + selector.matches(':').count();
    if error { vec![(position, 8)] } else { Vec::new() }
}

/// The class of the object an imported variable holds.
pub(super) fn variable_class(symbol: &str) -> Option<&'static str> {
    (symbol == "NSApp").then_some("NSApplication")
}

/// Framework classes with their superclasses and what some of their methods return; see the file's own words.
const KNOWN: &str = include_str!("known.txt");

/// Superclasses and result classes of well-known framework methods.
pub(super) struct Known {
    /// `None` for a root class.
    superclasses: HashMap<u32, Option<u32>>,
    /// By class, selector and whether a class method; `None` for an instance of the receiver's class.
    results: HashMap<(u32, u32, bool), Option<u32>>,
}

impl Known {
    pub fn new(symbols: &mut Interner) -> Known {
        let mut known = Known { superclasses: HashMap::new(), results: HashMap::new() };
        let mut class = 0;
        for line in KNOWN.lines().filter(|line| !line.starts_with('#')) {
            let mut words = line.split_whitespace();
            let Some(first) = words.next() else { continue };
            if !line.starts_with(' ') {
                class = symbols.id(first);
                let superclass = words.next().map(|name| symbols.id(name));
                known.superclasses.insert(class, superclass);
                continue;
            }
            let result = (first != "=").then(|| symbols.id(first));
            for method in words {
                let (meta, selector) = (method.starts_with('+'), &method[1..]);
                known.results.insert((class, symbols.id(selector), meta), result);
            }
        }
        known
    }

    pub fn superclass(&self, class: u32) -> Option<u32> {
        self.superclasses.get(&class).copied().flatten()
    }

    pub fn is_root(&self, class: u32) -> bool {
        self.superclasses.get(&class) == Some(&None)
    }

    pub fn result(&self, class: u32, selector: u32, meta: bool) -> Option<Option<u32>> {
        self.results.get(&(class, selector, meta)).copied()
    }
}
