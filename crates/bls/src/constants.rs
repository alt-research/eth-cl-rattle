// The numbers behind BLS12-381 and its hash to G2. Written by
// tools/constants.py, which derives and checks them.
//
// Limbs come least significant first. Field elements are in Montgomery form.

use crate::fp::Fp;
use crate::fp2::Fp2;

/// The modulus of the base field.
pub const P: [u64; 6] = [
    0xb9feffffffffaaab,
    0x1eabfffeb153ffff,
    0x6730d2a0f6b0f624,
    0x64774b84f38512bf,
    0x4b1ba7b6434bacd7,
    0x1a0111ea397fe69a,
];

/// Minus the inverse of `P` modulo 2^64.
pub const P_INVERSE: u64 = 0x89f3fffcfffcfffd;

/// 2^384 modulo `P`, which is one in Montgomery form.
pub const P_RADIX: [u64; 6] = [
    0x760900000002fffd,
    0xebf4000bc40c0002,
    0x5f48985753c758ba,
    0x77ce585370525745,
    0x5c071a97a256ec6d,
    0x15f65ec3fa80e493,
];

/// 2^768 modulo `P`.
pub const P_RADIX_SQUARED: [u64; 6] = [
    0xf4df1f341c341746,
    0x0a76e6a609d104f1,
    0x8de5476c4c95b6d5,
    0x67eb88a9939d83c0,
    0x9a793e85b519952d,
    0x11988fe592cae3aa,
];

/// The least number that counts as large: `(P + 1) / 2`.
pub const P_HALF: [u64; 6] = [
    0xdcff7fffffffd556,
    0x0f55ffff58a9ffff,
    0xb39869507b587b12,
    0xb23ba5c279c2895f,
    0x258dd3db21a5d66b,
    0x0d0088f51cbff34d,
];

/// The exponent that inverts.
pub const P_MINUS_TWO: [u64; 6] = [
    0xb9feffffffffaaa9,
    0x1eabfffeb153ffff,
    0x6730d2a0f6b0f624,
    0x64774b84f38512bf,
    0x4b1ba7b6434bacd7,
    0x1a0111ea397fe69a,
];

/// What `invert` has to multiply by at the end.
pub const P_INVERT: [u64; 6] = [
    0xc75b87eae4c078ae,
    0x5a053a5001d63318,
    0x7afc9aa5647bc96a,
    0x523ec3bd5b17b648,
    0x5f8a543218152dc6,
    0x03d6ad095ef691c4,
];

/// The exponent that gives `1 / sqrt(a)`, for a square `a`.
pub const P_ROOT: [u64; 6] = [
    0xee7fbfffffffeaaa,
    0x07aaffffac54ffff,
    0xd9cc34a83dac3d89,
    0xd91dd2e13ce144af,
    0x92c6e9ed90d2eb35,
    0x0680447a8e5ff9a6,
];

/// The order of the groups, and the modulus of the scalar field.
pub const ORDER: [u64; 4] = [
    0xffffffff00000001,
    0x53bda402fffe5bfe,
    0x3339d80809a1d805,
    0x73eda753299d7d48,
];

/// Minus the inverse of `ORDER` modulo 2^64.
pub const ORDER_INVERSE: u64 = 0xfffffffeffffffff;

/// 2^256 modulo `ORDER`.
pub const ORDER_RADIX: [u64; 4] = [
    0x00000001fffffffe,
    0x5884b7fa00034802,
    0x998c4fefecbc4ff5,
    0x1824b159acc5056f,
];

/// 2^512 modulo `ORDER`.
pub const ORDER_RADIX_SQUARED: [u64; 4] = [
    0xc999e990f3f29c6d,
    0x2b6cedcb87925c23,
    0x05d314967254398f,
    0x0748d9d99f59ff11,
];

/// The exponent that inverts.
pub const ORDER_MINUS_TWO: [u64; 4] = [
    0xfffffffeffffffff,
    0x53bda402fffe5bfe,
    0x3339d80809a1d805,
    0x73eda753299d7d48,
];

/// Minus the curve's parameter x.
pub const MINUS_X: u64 = 0xd201000000010000;

/// The square of x.
pub const X_SQUARED: u128 = 0xac45a4010001a4020000000100000000;

/// `2^255 / x^2`, rounded down.
pub const X_SQUARED_RECIPROCAL: u128 = 0xbe35f678f00fd56eb1fb72917b67f717;

/// The generator of G1.
pub const G1_X: Fp = Fp([
    0x5cb38790fd530c16,
    0x7817fc679976fff5,
    0x154f95c7143ba1c1,
    0xf0ae6acdf3d0e747,
    0xedce6ecc21dbf440,
    0x120177419e0bfb75,
]);

/// See `G1_X`.
pub const G1_Y: Fp = Fp([
    0xbaac93d50ce72271,
    0x8c22631a7918fd8e,
    0xdd595f13570725ce,
    0x51ac582950405194,
    0x0e1c8c3fad0059c0,
    0x0bbc3efc5008a26a,
]);

/// The generator of G2.
pub const G2_X: Fp2 = Fp2 {
    c0: Fp([
        0xf5f28fa202940a10,
        0xb3f5fb2687b4961a,
        0xa1a893b53e2ae580,
        0x9894999d1a3caee9,
        0x6f67b7631863366b,
        0x058191924350bcd7,
    ]),
    c1: Fp([
        0xa5a9c0759e23f606,
        0xaaa0c59dbccd60c3,
        0x3bb17e18e2867806,
        0x1b1ab6cc8541b367,
        0xc2b6ed0ef2158547,
        0x11922a097360edf3,
    ]),
};

/// See `G2_X`.
pub const G2_Y: Fp2 = Fp2 {
    c0: Fp([
        0x4c730af860494c4a,
        0x597cfa1f5e369c5a,
        0xe7e6856caa0a635a,
        0xbbefb5e96e0d495f,
        0x07d3a975f0ef25a2,
        0x0083fd8e7e80dae5,
    ]),
    c1: Fp([
        0xadc0fc92df64b05d,
        0x18aa270a2b1461dc,
        0x86adac6a3be4eba0,
        0x79495c4ec93da33a,
        0xe7175850a43ccaed,
        0x0b2bc2a163de1bf2,
    ]),
};

/// The cube root of one for which `(BETA x, y)` is `-x^2` times a point of G1.
pub const BETA: Fp = Fp([
    0x30f1361b798a64e8,
    0xf3b8ddab7ece5a2a,
    0x16a8ca3ac61577f7,
    0xc26a2ff874fd029b,
    0x3636b76660701c6e,
    0x051ba4ab241b6160,
]);

/// `(1 + u)^(i (P - 1) / 6)`, for i from one to five.
pub const FROBENIUS: [Fp2; 5] = [
    Fp2 {
        c0: Fp([
            0x07089552b319d465,
            0xc6695f92b50a8313,
            0x97e83cccd117228f,
            0xa35baecab2dc29ee,
            0x1ce393ea5daace4d,
            0x08f2220fb0fb66eb,
        ]),
        c1: Fp([
            0xb2f66aad4ce5d646,
            0x5842a06bfc497cec,
            0xcf4895d42599d394,
            0xc11b9cba40a8e8d0,
            0x2e3813cbe5a0de89,
            0x110eefda88847faf,
        ]),
    },
    Fp2 {
        c0: Fp([
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
        ]),
        c1: Fp([
            0xcd03c9e48671f071,
            0x5dab22461fcda5d2,
            0x587042afd3851b95,
            0x8eb60ebe01bacb9e,
            0x03f97d6e83d050d2,
            0x18f0206554638741,
        ]),
    },
    Fp2 {
        c0: Fp([
            0x7bcfa7a25aa30fda,
            0xdc17dec12a927e7c,
            0x2f088dd86b4ebef1,
            0xd1ca2087da74d4a7,
            0x2da2596696cebc1d,
            0x0e2b7eedbbfd87d2,
        ]),
        c1: Fp([
            0x7bcfa7a25aa30fda,
            0xdc17dec12a927e7c,
            0x2f088dd86b4ebef1,
            0xd1ca2087da74d4a7,
            0x2da2596696cebc1d,
            0x0e2b7eedbbfd87d2,
        ]),
    },
    Fp2 {
        c0: Fp([
            0x890dc9e4867545c3,
            0x2af322533285a5d5,
            0x50880866309b7e2c,
            0xa20d1b8c7e881024,
            0x14e4f04fe2db9068,
            0x14e56d3f1564853a,
        ]),
        c1: Fp([
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
        ]),
    },
    Fp2 {
        c0: Fp([
            0x82d83cf50dbce43f,
            0xa2813e53df9d018f,
            0xc6f0caa53c65e181,
            0x7525cf528d50fe95,
            0x4a85ed50f4798a6b,
            0x171da0fd6cf8eebd,
        ]),
        c1: Fp([
            0x3726c30af242c66c,
            0x7c2ac1aad1b6fe70,
            0xa04007fbba4b14a2,
            0xef517c3266341429,
            0x0095ba654ed2226b,
            0x02e370eccc86f7dd,
        ]),
    },
];

/// Each of those times its conjugate, for the square of the Frobenius map.
pub const FROBENIUS_SQUARED: [Fp; 5] = [
    Fp([
        0xecfb361b798dba3a,
        0xc100ddb891865a2c,
        0x0ec08ff1232bda8e,
        0xd5c13cc6f1ca4721,
        0x47222a47bf7b5c04,
        0x0110f184e51c5f59,
    ]),
    Fp([
        0x30f1361b798a64e8,
        0xf3b8ddab7ece5a2a,
        0x16a8ca3ac61577f7,
        0xc26a2ff874fd029b,
        0x3636b76660701c6e,
        0x051ba4ab241b6160,
    ]),
    Fp([
        0x43f5fffffffcaaae,
        0x32b7fff2ed47fffd,
        0x07e83a49a2e99d69,
        0xeca8f3318332bb7a,
        0xef148d1ea0f4c069,
        0x040ab3263eff0206,
    ]),
    Fp([
        0xcd03c9e48671f071,
        0x5dab22461fcda5d2,
        0x587042afd3851b95,
        0x8eb60ebe01bacb9e,
        0x03f97d6e83d050d2,
        0x18f0206554638741,
    ]),
    Fp([
        0x890dc9e4867545c3,
        0x2af322533285a5d5,
        0x50880866309b7e2c,
        0xa20d1b8c7e881024,
        0x14e4f04fe2db9068,
        0x14e56d3f1564853a,
    ]),
];

/// What the endomorphism psi of G2 scales x by.
pub const PSI_X: Fp2 = Fp2 {
    c0: Fp([
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
    ]),
    c1: Fp([
        0x890dc9e4867545c3,
        0x2af322533285a5d5,
        0x50880866309b7e2c,
        0xa20d1b8c7e881024,
        0x14e4f04fe2db9068,
        0x14e56d3f1564853a,
    ]),
};

/// What psi scales y by.
pub const PSI_Y: Fp2 = Fp2 {
    c0: Fp([
        0x3e2f585da55c9ad1,
        0x4294213d86c18183,
        0x382844c88b623732,
        0x92ad2afd19103e18,
        0x1d794e4fac7cf0b9,
        0x0bd592fc7d825ec8,
    ]),
    c1: Fp([
        0x7bcfa7a25aa30fda,
        0xdc17dec12a927e7c,
        0x2f088dd86b4ebef1,
        0xd1ca2087da74d4a7,
        0x2da2596696cebc1d,
        0x0e2b7eedbbfd87d2,
    ]),
};

/// What the square of psi scales x by. It negates y.
pub const PSI_SQUARED_X: Fp = Fp([
    0xcd03c9e48671f071,
    0x5dab22461fcda5d2,
    0x587042afd3851b95,
    0x8eb60ebe01bacb9e,
    0x03f97d6e83d050d2,
    0x18f0206554638741,
]);

/// Coefficient A of the curve that is 3-isogenous to G2's.
pub const SWU_A: Fp2 = Fp2 {
    c0: Fp([
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
    ]),
    c1: Fp([
        0xe53a000003135242,
        0x01080c0fdef80285,
        0xe7889edbe340f6bd,
        0x0b51375126310601,
        0x02d6985717c744ab,
        0x1220b4e979ea5467,
    ]),
};

/// Its coefficient B.
pub const SWU_B: Fp2 = Fp2 {
    c0: Fp([
        0x22ea00000cf89db2,
        0x6ec832df71380aa4,
        0x6e1b94403db5a66e,
        0x75bf3c53a79473ba,
        0x3dd3a569412c0a34,
        0x125cdb5e74dc4fd1,
    ]),
    c1: Fp([
        0x22ea00000cf89db2,
        0x6ec832df71380aa4,
        0x6e1b94403db5a66e,
        0x75bf3c53a79473ba,
        0x3dd3a569412c0a34,
        0x125cdb5e74dc4fd1,
    ]),
};

/// The Z of the map to it, which isn't a square.
pub const SWU_Z: Fp2 = Fp2 {
    c0: Fp([
        0x87ebfffffff9555c,
        0x656fffe5da8ffffa,
        0x0fd0749345d33ad2,
        0xd951e663066576f4,
        0xde291a3d41e980d3,
        0x0815664c7dfe040d,
    ]),
    c1: Fp([
        0x43f5fffffffcaaae,
        0x32b7fff2ed47fffd,
        0x07e83a49a2e99d69,
        0xeca8f3318332bb7a,
        0xef148d1ea0f4c069,
        0x040ab3263eff0206,
    ]),
};

/// The cube of `SWU_Z`.
pub const SWU_Z_CUBED: Fp2 = Fp2 {
    c0: Fp([
        0x87ebfffffff9555c,
        0x656fffe5da8ffffa,
        0x0fd0749345d33ad2,
        0xd951e663066576f4,
        0xde291a3d41e980d3,
        0x0815664c7dfe040d,
    ]),
    c1: Fp([
        0x3192ffffffdbaacf,
        0x0f3bff7180c3ffe2,
        0xefc9ae890958cd61,
        0xc6cb279bafa8fb7e,
        0xfac6689aa73897b5,
        0x1274a0ba7b752fb1,
    ]),
};

/// `SWU_Z` times `SWU_A`.
pub const SWU_Z_A: Fp2 = Fp2 {
    c0: Fp([
        0xe53a000003135242,
        0x01080c0fdef80285,
        0xe7889edbe340f6bd,
        0x0b51375126310601,
        0x02d6985717c744ab,
        0x1220b4e979ea5467,
    ]),
    c1: Fp([
        0xa989fffff9d8b0d2,
        0x3b47e7dda4b7faf3,
        0xff50678a26dffece,
        0xb24c28679aa8197a,
        0x908a1ebe5708d058,
        0x0fc0ba017f2b2466,
    ]),
};

/// A square root of minus the norm of `SWU_Z_CUBED`.
pub const SWU_ROOT: Fp = Fp([
    0xe4132bbd838cf70a,
    0x01d769ac83772c19,
    0xa83dd6e974c22e45,
    0xbc8ec3e777b08dff,
    0xc035c2042ecf5da3,
    0x073929e97f0850bf,
]);

/// The numerator of the isogeny's x, from the constant coefficient up.
pub const ISOGENY_X: [Fp2; 4] = [
    Fp2 {
        c0: Fp([
            0x47f671c71ce05e62,
            0x06dd57071206393e,
            0x7c80cd2af3fd71a2,
            0x048103ea9e6cd062,
            0xc54516acc8d037f6,
            0x13808f550920ea41,
        ]),
        c1: Fp([
            0x47f671c71ce05e62,
            0x06dd57071206393e,
            0x7c80cd2af3fd71a2,
            0x048103ea9e6cd062,
            0xc54516acc8d037f6,
            0x13808f550920ea41,
        ]),
    },
    Fp2 {
        c0: Fp([
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
        ]),
        c1: Fp([
            0x5fe55555554c71d0,
            0x873fffdd236aaaa3,
            0x6a6b4619b26ef918,
            0x21c2888408874945,
            0x2836cda7028cabc5,
            0x0ac73310a7fd5abd,
        ]),
    },
    Fp2 {
        c0: Fp([
            0x0a0c5555555971c3,
            0xdb0c00101f9eaaae,
            0xb1fb2f941d797997,
            0xd3960742ef416e1c,
            0xb70040e2c20556f4,
            0x149d7861e581393b,
        ]),
        c1: Fp([
            0xaff2aaaaaaa638e8,
            0x439fffee91b55551,
            0xb535a30cd9377c8c,
            0x90e144420443a4a2,
            0x941b66d3814655e2,
            0x0563998853fead5e,
        ]),
    },
    Fp2 {
        c0: Fp([
            0x40aac71c71c725ed,
            0x190955557a84e38e,
            0xd817050a8f41abc3,
            0xd86485d4c87f6fb1,
            0x696eb479f885d059,
            0x198e1a74328002d2,
        ]),
        c1: Fp([
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
        ]),
    },
];

/// What the isogeny multiplies y by, likewise.
pub const ISOGENY_Y: [Fp2; 4] = [
    Fp2 {
        c0: Fp([
            0x96d8f684bdfc77be,
            0xb530e4f43b66d0e2,
            0x184a88ff379652fd,
            0x57cb23ecfae804e1,
            0x0fd2e39eada3eba9,
            0x08c8055e31c5d5c3,
        ]),
        c1: Fp([
            0x96d8f684bdfc77be,
            0xb530e4f43b66d0e2,
            0x184a88ff379652fd,
            0x57cb23ecfae804e1,
            0x0fd2e39eada3eba9,
            0x08c8055e31c5d5c3,
        ]),
    },
    Fp2 {
        c0: Fp([
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
        ]),
        c1: Fp([
            0xbf0a71c71c91b406,
            0x4d6d55d28b7638fd,
            0x9d82f98e5f205aee,
            0xa27aa27b1d1a18d5,
            0x02c3b2b2d2938e86,
            0x0c7d13420b09807f,
        ]),
    },
    Fp2 {
        c0: Fp([
            0xd7f9555555531c74,
            0x21cffff748daaaa8,
            0x5a9ad1866c9bbe46,
            0x4870a2210221d251,
            0x4a0db369c0a32af1,
            0x02b1ccc429ff56af,
        ]),
        c1: Fp([
            0xe205aaaaaaac8e37,
            0xfcdc000768795556,
            0x0c96011a8a1537dd,
            0x1c06a963f163406e,
            0x010df44c82a881e6,
            0x174f45260f808feb,
        ]),
    },
    Fp2 {
        c0: Fp([
            0xa470bda12f67f35c,
            0xc0fe38e23327b425,
            0xc9d3d0f2c6f0678d,
            0x1c55c9935b5a982e,
            0x27f6c0e2f0746764,
            0x117c5e6e28aa9054,
        ]),
        c1: Fp([
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
            0x0000000000000000,
        ]),
    },
];

/// The x where the isogeny has its pole.
pub const ISOGENY_KERNEL: Fp2 = Fp2 {
    c0: Fp([
        0x97c3ffffffec0014,
        0x304fffb18fafffef,
        0x2f715db9d179b077,
        0x8bf5b329133064dc,
        0x9a7b4eb7c5bc827b,
        0x184032e579fa0c29,
    ]),
    c1: Fp([
        0x223b00000013aa97,
        0xee5c004d21a40010,
        0x37bf74e7253745ac,
        0xd881985be054ade3,
        0xb0a058fe7d8f2a5b,
        0x01c0df04bf85da70,
    ]),
};
