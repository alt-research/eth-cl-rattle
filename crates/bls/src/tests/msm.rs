use crate::curve::Affine;
use crate::curve::to_affine_all;
use crate::field::Ring;
use crate::fp::Fp;
use crate::fr::Fr;
use crate::g1::{G1, G1Affine};
use crate::msm::*;
use crate::tests::random::Random;

fn points(random: &mut Random, count: usize) -> Vec<G1Affine> {
    let g = Affine::<Fp>::generator().to_jacobian();
    let mut out = Vec::new();
    for _ in 0..count {
        out.push(g.mul_fr(&random.fr()));
    }
    to_affine_all(&out)
}

#[test]
fn sums() {
    let mut random = Random::new(15);
    let mut list = points(&mut random, 20);
    // Equal points, opposite ones and infinity.
    list.push(list[3]);
    list.push(list[4].neg());
    list.push(Affine::infinity());
    list.push(list[0]);
    list.push(list[0]);
    for count in 0..list.len() {
        let mut expected = G1::infinity();
        for p in &list[..count] {
            expected = expected.add_affine(p);
        }
        assert!(expected.is_same(&sum(&list[..count])));
    }
    assert!(sum(&[list[0], list[0].neg()]).is_infinity());
    assert_eq!(
        sum(&[list[0], list[0]]),
        list[0].to_jacobian().double().to_affine()
    );
}

#[test]
fn multiples() {
    let mut random = Random::new(16);
    let mut list = points(&mut random, 300);
    list[7] = Affine::infinity();
    list[8] = list[9];
    list[10] = list[11].neg();
    let mut scalars: Vec<Fr> = (0..300).map(|_| random.fr()).collect();
    scalars[0] = Fr::ZERO;
    scalars[1] = Fr::ONE.neg();
    scalars[8] = scalars[9];
    scalars[10] = scalars[11];
    for count in [0, 1, 2, 3, 12, 50, 300] {
        let mut expected = G1::infinity();
        for i in 0..count {
            expected = expected.add(&list[i].to_jacobian().mul_fr(&scalars[i]));
        }
        let result = msm(&list[..count], &scalars[..count]);
        assert!(result.is_same(&expected.to_affine()));
    }
    let several = sums_of_multiples(&with_images(&list), &halves(&scalars), 60);
    assert_eq!(several.len(), 10);
    for (i, sum) in several.iter().enumerate() {
        let range = 30 * i..30 * i + 30;
        let expected = msm(&list[range.clone()], &scalars[range]);
        assert!(sum.is_same(&expected.to_affine()));
    }
    let same = vec![list[0]; 100];
    let ones = vec![Fr::ONE; 100];
    let expected = list[0].to_jacobian().mul_fr(&Fr::from_u64(100));
    assert!(msm(&same, &ones).is_same(&expected.to_affine()));
}

#[test]
fn every_width() {
    let mut random = Random::new(17);
    let p = points(&mut random, 1);
    for scalar in [1, 2, u128::MAX, u128::MAX - 1, 1 << 127, u64::MAX as u128] {
        let limbs = [scalar as u64, (scalar >> 64) as u64];
        let expected = p[0].to_jacobian().mul(&limbs).to_affine();
        assert!(sum_of_multiples(&p, &[scalar]).is_same(&expected));
        for width in 2..=13 {
            let windows = Windows {
                width,
                count: 130usize.div_ceil(width),
            };
            let shifted = shift_digits(scalar, &windows);
            let mut total = G1::infinity();
            for window in (0..windows.count).rev() {
                for _ in 0..width {
                    total = total.double();
                }
                if let Some((bucket, is_negative)) = digit(&shifted, &windows, window) {
                    let part = p[0].to_jacobian().mul(&[bucket as u64 + 1]);
                    total = total.add(&if is_negative { part.neg() } else { part });
                }
            }
            assert!(total.is_same(&expected));
        }
    }
}
