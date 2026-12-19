//! The Identified Object semantic tag namespace (Standard Namespaces 28,
//! provisional): a sensor tags what it detected with the most specific
//! tag it enables.
#![cfg(feature = "provisional")]

use weft_node::app::identified_object::{self as io, tag::*};

// A sensor that tells dogs and cats apart tags a dog Dog, not Pet; one
// that only knows pets tags it Pet, and one that knows only animals
// Animal. Every tag of the namespace has its name.
// req: NS-28-001
#[test]
fn a_pet_gets_its_specific_tag() {
    assert_eq!(io::NAMESPACE, 0x49);
    let fine = [PERSON, ADULT, CHILD, PET, DOG, CAT, ANIMAL];
    assert_eq!(io::tag_for(DOG, &fine), DOG);
    assert_eq!(io::tag_for(CAT, &fine), CAT);
    assert!(io::specific_enough(DOG, DOG, &fine));
    assert!(!io::specific_enough(PET, DOG, &fine));
    assert!(!io::specific_enough(ANIMAL, CAT, &fine));
    assert_eq!(io::tag_for(DOG, &[PET, ANIMAL]), PET);
    assert!(io::specific_enough(PET, DOG, &[PET, ANIMAL]));
    assert_eq!(io::tag_for(CAT, &[ANIMAL]), ANIMAL);
    assert_eq!(io::tag_for(CAT, &[PERSON]), UNKNOWN);
    for t in 0..=LAST {
        assert!(io::name(t).is_some(), "{t}");
    }
    assert_eq!(io::name(LAST + 1), None);
}

// Likewise a sensor that tells adults from children tags them Adult or
// Child, never Person; one that cannot says Person.
// req: NS-28-003
#[test]
fn a_person_gets_its_specific_tag() {
    let fine = [PERSON, ADULT, CHILD];
    assert_eq!(io::tag_for(CHILD, &fine), CHILD);
    assert_eq!(io::tag_for(ADULT, &fine), ADULT);
    assert!(!io::specific_enough(PERSON, CHILD, &fine));
    assert_eq!(io::tag_for(CHILD, &[PERSON]), PERSON);
    assert_eq!(io::tag_for(PERSON, &fine), PERSON);
    assert_eq!(io::tag_for(CAR, &[VEHICLE]), VEHICLE);
}
