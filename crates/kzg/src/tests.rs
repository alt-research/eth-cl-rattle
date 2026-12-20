// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::Error;
use crate::fft::*;
use crate::setup::read_list;
use bls::{Fr, G1, Ring};

fn values(count: u64) -> Vec<Fr> {
    (0..count).map(|i| Fr::from_u64(i * i + 5)).collect()
}

#[test]
fn roots_have_their_order() {
    let roots = Roots::new(7);
    assert_eq!(roots.count(), 128);
    assert_eq!(roots.power(1).pow(&[64]), Fr::ONE.neg());
    assert_eq!(roots.power(129), roots.power(1));
    assert_eq!(Roots::new(0).count(), 1);
}

#[test]
fn evaluation_is_horners() {
    let roots = Roots::new(5);
    let coefficients = values(16);
    let mut out = coefficients.clone();
    roots.evaluate(&mut out);
    for i in 0..16 {
        let x = roots.power(2 * reverse_bits(i, 4));
        let mut expected = Fr::ZERO;
        for c in coefficients.iter().rev() {
            expected = expected.mul(&x).add(c);
        }
        assert_eq!(out[i], expected);
    }
    roots.interpolate(&mut out);
    for i in 0..16 {
        assert_eq!(out[i], coefficients[i].mul(&Fr::from_u64(16)));
    }
}

#[test]
fn points_go_the_same_way() {
    let roots = Roots::new(3);
    let g = bls::Affine::<bls::Fp>::generator().to_jacobian();
    let mut scalars = values(8);
    let mut points: Vec<G1> = scalars.iter().map(|s| g.mul_fr(s)).collect();
    roots.evaluate(&mut scalars);
    roots.evaluate(&mut points);
    for i in 0..8 {
        assert!(points[i].is_same(&g.mul_fr(&scalars[i]).to_affine()));
    }
    roots.interpolate(&mut scalars);
    roots.interpolate(&mut points);
    for i in 0..8 {
        assert!(points[i].is_same(&g.mul_fr(&scalars[i]).to_affine()));
    }
}

#[test]
fn lists() {
    let text = r#" { "a" : [ "0x01", "0xfF" ], "b":[], "c": ["0x1234"] }"#;
    assert_eq!(read_list::<1>(text, "a", 2), Ok(vec![[1], [255]]));
    assert_eq!(read_list::<2>(text, "c", 1), Ok(vec![[0x12, 0x34]]));
    assert_eq!(read_list::<1>(text, "a", 1), Err(Error::Setup));
    assert_eq!(read_list::<1>(text, "a", 3), Err(Error::Setup));
    assert_eq!(read_list::<1>(text, "c", 1), Err(Error::Setup));
    assert_eq!(read_list::<1>(text, "d", 1), Err(Error::Setup));
    // No part of the text is enough, and none makes it panic.
    for end in 0..text.len() - 3 {
        assert!(read_list::<2>(&text[..end], "c", 1).is_err());
    }
    for bad in ["{\"c\":[\"0x12g4\"]}", "{\"c\":[\"1234ab\"]}", "{c", "[]"] {
        assert_eq!(read_list::<2>(bad, "c", 1), Err(Error::Setup));
    }
}
