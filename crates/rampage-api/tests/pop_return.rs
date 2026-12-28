//! A load of the saved return address into pc returns: `ldr pc, [sp], #4`, how ARM pops a lone `push {lr}`, read as
//! an indirect jump, so the function ended in a call through `UNRECOVERED_JUMPTABLE`. tests/fixtures/src/pop-return.c
//! says what each function is there for.

use rampage_api::Project;

fn open(target: &str) -> Project {
    let path = format!("{}/../../tests/fixtures/bin/pop-return-{target}.elf", env!("CARGO_MANIFEST_DIR"));
    Project::new(rampage_loaders::Binary::open(path).unwrap())
}

fn code(project: &Project, function: &str) -> String {
    let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == function).unwrap();
    project.decompile(symbol.address).unwrap().code
}

#[test]
fn a_popped_return_address_is_a_return() {
    for target in ["arm", "thumb"] {
        let project = open(target);
        for function in ["count_down", "copy_words", "find_zero", "call_on_one_path"] {
            let code = code(&project, function);
            // `_start` calls them in turn and sets no registers, so what each leaves in r0 goes to the next.
            assert!(code.contains("return"), "{target}: {code}");
            for wrong in ["UNRECOVERED_JUMPTABLE", "(*", "WARNING"] {
                assert!(!code.contains(wrong), "{target}: {code}");
            }
        }
    }
}

/// The word popped into pc is one the function pushed over the return address: a jump to its second parameter. ARM
/// only, as the Thumb specification reads every `pop {pc}` as a return.
#[test]
fn a_popped_word_that_is_not_the_return_address_is_not_a_return() {
    let project = open("arm");
    for function in ["jump_popped", "jump_popped_predicated"] {
        let code = code(&project, function);
        assert_eq!(code.matches("(*UNRECOVERED_JUMPTABLE)()").count(), 1, "{code}");
    }
}

/// The same where only one path puts another word in the return address's place.
#[test]
fn a_return_address_replaced_on_one_path_is_not_a_return() {
    let code = code(&open("arm"), "jump_on_one_path");
    assert_eq!(code.matches("(*UNRECOVERED_JUMPTABLE)(").count(), 1, "{code}");
}
