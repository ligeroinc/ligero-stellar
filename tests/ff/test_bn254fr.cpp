#include <ligetron/webgpu/powmod_context.hpp>

#define BOOST_TEST_MODULE "FiniteField.Bn254Fr"

#include <boost/test/included/unit_test.hpp>
#include <ligetron/ff/bn254fr.hpp>

using ligero::ff::bn254fr;

using storage = typename bn254fr::storage_type;

// -----------------------------------------------------------------------------
// Construction / assignment / data() access
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(construction_and_assignment) {
    // default ctor should compile and produce valid storage
    {
        bn254fr a;
        (void)a.data(); // must be a valid mpz_class&
    }

    // construct from small integer
    {
        bn254fr one(1u);
        BOOST_TEST(one.data() == mpz_class(1));

        bn254fr two(2u);
        BOOST_TEST(two.data() == mpz_class(2));

        bn254fr zero(0u);
        BOOST_TEST(zero.data() == mpz_class(0));
    }

    // construct from const char* (if supported)
    {
        bn254fr three("3");
        bn254fr also_three(3u);
        BOOST_TEST(three.data() == also_three.data());

        bn254fr zero_str("0");
        BOOST_TEST(zero_str.data() == mpz_class(0));
    }

    // construct from mpz_class with reduce_modulus = true
    {
        const mpz_class& p = bn254fr::modulus();
        mpz_class p_plus_1 = p + 1;

        bn254fr r_auto(p_plus_1, /*reduce_modulus=*/true);
        // should canonicalize to 1 mod p
        BOOST_TEST(r_auto.data() == mpz_class(1));
    }

    // construct from mpz_class with reduce_modulus = false
    {
        const mpz_class& p = bn254fr::modulus();
        mpz_class p_plus_1 = p + 1;

        bn254fr r_raw(p_plus_1, /*reduce_modulus=*/false);

        // not reduced yet
        BOOST_TEST(r_raw.data() == p_plus_1);

        r_raw.reduce();
        BOOST_TEST(r_raw.data() == mpz_class(1));
    }

    // assignment from mpz_class
    {
        bn254fr x;
        mpz_class nine = 9;
        x = nine;
        BOOST_TEST(x.data() == mpz_class(9));
    }

    // assignment from integral
    {
        bn254fr x;
        x = 5u;
        BOOST_TEST(x.data() == mpz_class(5));
    }

    // data() should give mutable reference; const should match mutable
    {
        bn254fr x(7u);
        mpz_class& ref_mut = x.data();
        const mpz_class& ref_const = static_cast<const bn254fr&>(x).data();
        BOOST_TEST(ref_mut == ref_const);

        // mutate underlying mpz_class via ref
        ref_mut = 9;
        BOOST_TEST(x.data() == mpz_class(9));
    }
}

// -----------------------------------------------------------------------------
// set_zero / set_one basic helpers
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(zero_one_helpers) {
    bn254fr z(123u);
    z.set_zero();
    BOOST_TEST(z.data() == mpz_class(0));

    bn254fr o(123u);
    o.set_one();
    BOOST_TEST(o.data() == mpz_class(1));

    // idempotence
    z.set_zero();
    BOOST_TEST(z.data() == mpz_class(0));

    o.set_one();
    BOOST_TEST(o.data() == mpz_class(1));
}

// -----------------------------------------------------------------------------
// Addition
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(addition_properties) {
    bn254fr zero(0u);
    bn254fr one_(1u);
    bn254fr two_(2u);
    bn254fr three_(3u);

    // x + 0 == x, 0 + x == x
    {
        bn254fr out1, out2;
        bn254fr::add(out1, one_, zero);
        bn254fr::add(out2, zero, one_);
        BOOST_TEST(out1.data() == one_.data());
        BOOST_TEST(out2.data() == one_.data());
    }

    // 1 + 2 == 3
    {
        bn254fr out;
        bn254fr::add(out, one_, two_);
        BOOST_TEST(out.data() == three_.data());
    }

    // commutativity
    {
        bn254fr out1, out2;
        bn254fr::add(out1, one_, two_);
        bn254fr::add(out2, two_, one_);
        BOOST_TEST(out1.data() == out2.data());
    }

    // (p-1) + 1 == 0
    {
        const mpz_class& p = bn254fr::modulus();
        mpz_class p_minus_1 = p - 1;

        bn254fr pm1(p_minus_1, /*reduce_modulus=*/true); // canonical p-1
        bn254fr sum;
        bn254fr::add(sum, pm1, one_);
        BOOST_TEST(sum.data() == mpz_class(0));
    }

    // operator+
    {
        bn254fr sum = one_ + two_;
        BOOST_TEST(sum.data() == three_.data());
    }
}

// -----------------------------------------------------------------------------
// Subtraction
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(subtraction_properties) {
    bn254fr zero(0u);
    bn254fr one_(1u);
    bn254fr two_(2u);

    // x - x == 0
    {
        bn254fr out;
        bn254fr::sub(out, two_, two_);
        BOOST_TEST(out.data() == mpz_class(0));
    }

    // 2 - 1 == 1
    {
        bn254fr out;
        bn254fr::sub(out, two_, one_);
        BOOST_TEST(out.data() == mpz_class(1));
    }

    // 0 - 1 == p-1
    {
        const mpz_class& p = bn254fr::modulus();
        mpz_class p_minus_1 = p - 1;

        bn254fr out;
        bn254fr::sub(out, zero, one_);
        BOOST_TEST(out.data() == p_minus_1);
    }

    // operator-
    {
        bn254fr diff = two_ - one_;
        BOOST_TEST(diff.data() == mpz_class(1));

        bn254fr wrap = zero - one_;
        const mpz_class& p = bn254fr::modulus();
        BOOST_TEST(wrap.data() == (p - 1));
    }
}

// -----------------------------------------------------------------------------
// Negation
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(negation_properties) {
    bn254fr zero(0u);
    bn254fr one_(1u);

    // -0 == 0
    {
        bn254fr out;
        bn254fr::neg(out, zero);
        BOOST_TEST(out.data() == mpz_class(0));

        bn254fr op_wrap = -zero;
        BOOST_TEST(op_wrap.data() == mpz_class(0));
    }

    // -(1) == p-1
    {
        bn254fr out;
        bn254fr::neg(out, one_);

        const mpz_class& p = bn254fr::modulus();
        mpz_class p_minus_1 = p - 1;
        BOOST_TEST(out.data() == p_minus_1);

        bn254fr via_op = -one_;
        BOOST_TEST(via_op.data() == p_minus_1);
    }

    // double neg == identity
    {
        bn254fr x(123u);
        bn254fr tmp;
        bn254fr::neg(tmp, x); // tmp = -x
        bn254fr back;
        bn254fr::neg(back, tmp); // back = -(-x)
        BOOST_TEST(back.data() == x.data());
    }
}

// -----------------------------------------------------------------------------
// Multiplication
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(multiplication_properties) {
    bn254fr zero(0u);
    bn254fr one_(1u);
    bn254fr two_(2u);
    bn254fr three_(3u);

    // x * 0 == 0
    {
        bn254fr out;
        bn254fr::mul(out, two_, zero);
        BOOST_TEST(out.data() == mpz_class(0));
    }

    // x * 1 == x
    {
        bn254fr out;
        bn254fr::mul(out, three_, one_);
        BOOST_TEST(out.data() == three_.data());
    }

    // commutativity: a*b == b*a
    {
        bn254fr out1, out2;
        bn254fr::mul(out1, two_, three_);
        bn254fr::mul(out2, three_, two_);
        BOOST_TEST(out1.data() == out2.data());
    }

    // associativity sanity: (2*3)*1 == 2*(3*1)
    {
        bn254fr t1, t2, left, right;
        bn254fr::mul(t1, two_, three_); // 6
        bn254fr::mul(left, t1, one_);   // 6

        bn254fr::mul(t2, three_, one_); // 3
        bn254fr::mul(right, two_, t2);  // 6
        BOOST_TEST(left.data() == right.data());
    }

    // operator* check basic
    {
        bn254fr prod = two_ * three_; // 6 mod p
        bn254fr check;
        bn254fr::mul(check, two_, three_);
        BOOST_TEST(prod.data() == check.data());
    }
}

// -----------------------------------------------------------------------------
// Squaring
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(squaring_properties) {
    // sqr(x) == x*x
    bn254fr x(777u);
    bn254fr sq, mulxx;
    bn254fr::sqr(sq, x);
    bn254fr::mul(mulxx, x, x);
    BOOST_TEST(sq.data() == mulxx.data());
}

// -----------------------------------------------------------------------------
// powm_ui (modular exponentiation by uint32_t exponent)
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(powm_ui_properties) {
    // helper: naive reference pow, using repeated multiply in the field
    auto naive_pow = [](const bn254fr& base, uint32_t exp) {
        bn254fr acc(1u);
        for (uint32_t i = 0; i < exp; ++i) {
            bn254fr tmp;
            bn254fr::mul(tmp, acc, base);
            acc = tmp;
        }
        return acc;
    };

    // --- 1. x^0 == 1 (including 0^0)
    {
        bn254fr a(7u);
        bn254fr b(0u);

        bn254fr ax0, bx0;
        bn254fr::powm_ui(ax0, a, 0u);
        bn254fr::powm_ui(bx0, b, 0u);

        BOOST_TEST(ax0.data() == mpz_class(1));
        BOOST_TEST(bx0.data() == mpz_class(1));
    }

    // --- 2. x^1 == x, and base should remain unchanged
    {
        bn254fr a(13u);
        mpz_class before = a.data();

        bn254fr ax1;
        bn254fr::powm_ui(ax1, a, 1u);

        BOOST_TEST(ax1.data() == a.data());
        BOOST_TEST(a.data() == before); // base must not be mutated
    }

    // --- 3. x^2 == x * x
    {
        bn254fr a(9u);

        bn254fr a2;
        bn254fr::powm_ui(a2, a, 2u);

        bn254fr axa;
        bn254fr::mul(axa, a, a);

        BOOST_TEST(a2.data() == axa.data());
    }

    // --- 4. x^n matches naive_pow(x,n) for a range of exponents
    {
        constexpr uint32_t bases[] = {0, 1, 2, 5, 13, 42};
        constexpr uint32_t exps[] = {0, 1, 2, 3, 5, 10, 31, 12345};

        for (auto bv : bases) {
            for (auto e : exps) {
                bn254fr base(bv);

                bn254fr got;
                bn254fr::powm_ui(got, base, e);

                bn254fr expected = naive_pow(base, e);

                BOOST_TEST(got.data() == expected.data());

                // result should already be canonical mod p.
                bn254fr canon_check = got;
                canon_check.reduce();
                BOOST_TEST(got.data() == canon_check.data());
            }
        }
    }

    // --- 5. 0^n == 0 for n > 0
    {
        bn254fr zero(0u);

        bn254fr z2;
        bn254fr::powm_ui(z2, zero, 2u);
        BOOST_TEST(z2.data() == mpz_class(0));

        bn254fr z10;
        bn254fr::powm_ui(z10, zero, 10u);
        BOOST_TEST(z10.data() == mpz_class(0));

        // sanity: 0^1 == 0
        bn254fr z1;
        bn254fr::powm_ui(z1, zero, 1u);
        BOOST_TEST(z1.data() == mpz_class(0));
    }

    // --- 6. (a*b)^n == a^n * b^n
    // This is true in a multiplicative group mod prime p.
    // We'll test with nonzero bases.
    {
        bn254fr a(7u);
        bn254fr b(11u);

        // compute (a*b)
        bn254fr ab;
        bn254fr::mul(ab, a, b);

        // choose a few n
        constexpr uint32_t exps2[] = {1, 2, 3, 5, 17};

        for (auto e : exps2) {
            // left = (a*b)^e
            bn254fr left;
            bn254fr::powm_ui(left, ab, e);

            // right = a^e * b^e
            bn254fr ae;
            bn254fr be;
            bn254fr::powm_ui(ae, a, e);
            bn254fr::powm_ui(be, b, e);

            bn254fr right;
            bn254fr::mul(right, ae, be);

            BOOST_TEST(left.data() == right.data());
        }
    }

    // --- 7. powm_ui should not mutate the base (again, multiple exps)
    {
        bn254fr base(123u);
        mpz_class before = base.data();

        bn254fr out;
        bn254fr::powm_ui(out, base, 31u);

        BOOST_TEST(base.data() == before);
    }
}

// -----------------------------------------------------------------------------
// Inversion
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(inversion_properties) {
    // inv(x)*x == 1 for x != 0
    bn254fr x(5u);
    BOOST_TEST(x.data() != mpz_class(0));

    bn254fr invx;
    bn254fr::inv(invx, x);

    bn254fr should_be_one;
    bn254fr::mul(should_be_one, x, invx);
    BOOST_TEST(should_be_one.data() == mpz_class(1));

    // inv(a) * a == 1 for a bunch of values
    constexpr uint32_t vals[] = {1, 2, 3, 4, 5, 7, 9, 13, 42, 123, 999};
    for (auto v : vals) {
        bn254fr a(v);
        bn254fr ainv;
        bn254fr::inv(ainv, a);

        bn254fr one_test;
        bn254fr::mul(one_test, a, ainv);
        BOOST_TEST(one_test.data() == mpz_class(1));
    }
}

// -----------------------------------------------------------------------------
// Division
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(division_properties) {
    bn254fr x(7u);
    bn254fr y(5u);

    // div(x,y) == x * inv(y)
    {
        bn254fr xy_div;
        bn254fr::div(xy_div, x, y);

        bn254fr invy;
        bn254fr::inv(invy, y);

        bn254fr xy_mul;
        bn254fr::mul(xy_mul, x, invy);

        BOOST_TEST(xy_div.data() == xy_mul.data());

        // operator/
        bn254fr op_div = x / y;
        BOOST_TEST(op_div.data() == xy_mul.data());
    }

    // x/x == 1
    {
        bn254fr out;
        bn254fr::div(out, x, x);
        BOOST_TEST(out.data() == mpz_class(1));

        bn254fr op_div = x / x;
        BOOST_TEST(op_div.data() == mpz_class(1));
    }

    // (a/b)*b == a for several nonzero b
    constexpr uint32_t vals[] = {1, 2, 3, 4, 5, 7, 9, 13, 42, 123, 999};
    for (auto av : vals) {
        for (auto bv : vals) {
            bn254fr a(av), b(bv);

            bn254fr a_over_b;
            bn254fr::div(a_over_b, a, b);

            bn254fr back;
            bn254fr::mul(back, a_over_b, b);

            BOOST_TEST(back.data() == a.data());
        }
    }
}

// -----------------------------------------------------------------------------
// Barrett reduction
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(barrett_reduce_properties) {
    {
        bn254fr x;
        x.set_zero();
        x.barrett_reduce();

        BOOST_TEST(x.data() == 0);
    }

    {
        const mpz_class& p = bn254fr::modulus();
        mpz_class p_minus_1 = p - 1;

        bn254fr x(p_minus_1 * p_minus_1, /*reduce_modulus=*/false);

        x.barrett_reduce();
        BOOST_TEST(x.data() == mpz_class(1));

        // idempotence
        x.barrett_reduce();
        BOOST_TEST(x.data() == mpz_class(1));
    }
}

// -----------------------------------------------------------------------------
// Montgomery form / Montgomery multiplication
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(montgomery_arithmetic_properties) {
    // Only run this block if the policy actually provides Montgomery support.
    if constexpr (requires(bn254fr& e,
                           bn254fr& out,
                           const bn254fr& x,
                           const bn254fr& y) {
                      e.to_montgomery();
                      e.from_montgomery();
                      e.montgomery_mul(out, x, y);
                  }) {
        // 1. Round-trip to_montgomery() / from_montgomery() should be identity
        {
            bn254fr x(7u);       // canonical 7
            bn254fr x_orig = x;  // save canonical
            x.to_montgomery();   // now x is in Montgomery domain
            x.from_montgomery(); // back to normal
            BOOST_TEST(x.data() == x_orig.data());
        }

        // Check round-trip for 0
        {
            bn254fr z(0u);
            bn254fr z_orig = z;
            z.to_montgomery();
            z.from_montgomery();
            BOOST_TEST(z.data() == z_orig.data());
        }

        // Check round-trip for 1
        {
            bn254fr o(1u);
            bn254fr o_orig = o;
            o.to_montgomery();
            o.from_montgomery();
            BOOST_TEST(o.data() == o_orig.data());
        }

        // 2. montgomery_mul should match regular field mul
        //    Algorithm:
        //      aM = a (to_montgomery)
        //      bM = b (to_montgomery)
        //      prodM = montgomery_mul(aM, bM)
        //      prod = prodM (from_montgomery)
        //      compare with normal mul(a,b)
        //
        {
            bn254fr a(7u);
            bn254fr b(13u);

            // reference product using normal field mul
            bn254fr ref_prod;
            bn254fr::mul(ref_prod, a, b); // ref_prod = a*b mod p

            // put a,b into Montgomery domain
            bn254fr aM = a;
            bn254fr bM = b;
            aM.to_montgomery();
            bM.to_montgomery();

            // montgomery multiply (result stays in Montgomery domain)
            bn254fr prodM;
            bn254fr dummy; // just an instance to call the non-static member
            dummy.montgomery_mul(prodM, aM, bM);

            // bring product back from Montgomery domain
            bn254fr prod = prodM;
            prod.from_montgomery();

            // compare
            BOOST_TEST(prod.data() == ref_prod.data());
        }

        // 3. More values sanity (covers 0 and 1 edge behavior)
        //    We also want: a * 0 == 0, a * 1 == a
        {
            constexpr uint32_t vals[] = {0, 1, 2, 3, 5, 9, 42, 123};

            for (auto av : vals) {
                for (auto bv : vals) {
                    bn254fr a(av);
                    bn254fr b(bv);

                    // reference: a*b
                    bn254fr ref_ab;
                    bn254fr::mul(ref_ab, a, b);

                    // convert a,b to Montgomery form
                    bn254fr aM = a;
                    bn254fr bM = b;
                    aM.to_montgomery();
                    bM.to_montgomery();

                    // prodM = montgomery_mul(aM, bM)
                    bn254fr prodM;
                    bn254fr dummy;
                    dummy.montgomery_mul(prodM, aM, bM);

                    // back to regular form
                    bn254fr prod = prodM;
                    prod.from_montgomery();

                    // must match reference a*b
                    BOOST_TEST(prod.data() == ref_ab.data());
                }
            }
        }

        // 4. Montgomery multiplication associativity sanity:
        //    (a*b)*c == a*(b*c)   all via montgomery_mul
        //
        //    We'll do:
        //      aM,bM,cM in Montgomery
        //      leftM  = montgomery_mul(montgomery_mul(aM,bM), cM)
        //      rightM = montgomery_mul(aM, montgomery_mul(bM,cM))
        //      from_montgomery(leftM) == from_montgomery(rightM)
        {
            bn254fr a(6u), b(11u), c(19u);

            bn254fr aM = a;
            aM.to_montgomery();
            bn254fr bM = b;
            bM.to_montgomery();
            bn254fr cM = c;
            cM.to_montgomery();

            bn254fr abM;
            {
                bn254fr dummy;
                dummy.montgomery_mul(abM, aM, bM); // ab in Mont
            }

            bn254fr leftM;
            {
                bn254fr dummy;
                dummy.montgomery_mul(leftM, abM, cM); // (ab)*c in Mont
            }

            bn254fr bcM;
            {
                bn254fr dummy;
                dummy.montgomery_mul(bcM, bM, cM); // bc in Mont
            }

            bn254fr rightM;
            {
                bn254fr dummy;
                dummy.montgomery_mul(rightM, aM, bcM); // a*(bc) in Mont
            }

            // bring both sides back
            bn254fr left = leftM;
            left.from_montgomery();
            bn254fr right = rightM;
            right.from_montgomery();

            BOOST_TEST(left.data() == right.data());
        }
    } else {
        // If Montgomery isn't enabled for this Policy, don't fail the suite.
        BOOST_TEST(true);
    }
}

// -----------------------------------------------------------------------------
// Plain modular reduce()
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(reduce_properties) {
    const mpz_class& p = bn254fr::modulus();
    mpz_class p_val = p;
    mpz_class p_plus_1 = p + 1;

    // p+1 -> 1
    {
        bn254fr x(p_plus_1, /*reduce_modulus=*/false);
        x.reduce();
        BOOST_TEST(x.data() == mpz_class(1));

        bn254fr x_auto(p_plus_1, /*reduce_modulus=*/true);
        BOOST_TEST(x_auto.data() == mpz_class(1));
    }

    // p -> 0
    {
        bn254fr y(p_val, /*reduce_modulus=*/false);
        y.reduce();
        BOOST_TEST(y.data() == mpz_class(0));

        bn254fr y_auto(p_val, /*reduce_modulus=*/true);
        BOOST_TEST(y_auto.data() == mpz_class(0));
    }

    // canonical values stay canonical
    {
        bn254fr z0(0u);
        z0.reduce();
        BOOST_TEST(z0.data() == mpz_class(0));

        bn254fr z1(1u);
        z1.reduce();
        BOOST_TEST(z1.data() == mpz_class(1));
    }
}

// -----------------------------------------------------------------------------
// import_limbs / export_limbs roundtrip
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(import_export_limbs_roundtrip) {
    if constexpr (requires(bn254fr& e,
                           std::span<const uint32_t> in,
                           std::span<uint32_t> out) {
                      e.import_limbs(in);
                      (void)e.export_limbs(out);
                  }) {
        // generate deterministic limb data
        std::array<uint32_t, 16> src_limbs{};
        for (size_t i = 0; i < src_limbs.size(); ++i)
            src_limbs[i] = static_cast<uint32_t>(0xA5A50000u + i);

        bn254fr a;
        a.import_limbs(
            std::span<const uint32_t>(src_limbs.data(), src_limbs.size()));

        // Export
        std::array<uint32_t, 32> dst_limbs{};
        size_t written = a.export_limbs(
            std::span<uint32_t>(dst_limbs.data(), dst_limbs.size()));
        BOOST_TEST(written <= dst_limbs.size());

        // Re-import to a2
        bn254fr a2;
        a2.import_limbs(std::span<const uint32_t>(dst_limbs.data(), written));

        // Canonicalize both before compare
        bn254fr a_red = a;
        bn254fr a2_red = a2;
        a_red.reduce();
        a2_red.reduce();

        BOOST_TEST(a_red.data() == a2_red.data());
    }
}

// -----------------------------------------------------------------------------
// Algebraic laws on a selection of constants
// (kept together because they jointly assert ring/field laws, not just one op)
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(algebraic_laws_small_constants) {
    constexpr uint32_t vals[] = {0, 1, 2, 3, 4, 5, 7, 9, 13, 42, 123, 999};

    // distributivity: a*(b+c) == a*b + a*c
    for (auto av : vals) {
        for (auto bv : vals) {
            for (auto cv : vals) {
                bn254fr a(av), b(bv), c(cv);

                bn254fr b_plus_c;
                bn254fr::add(b_plus_c, b, c);

                bn254fr left;
                bn254fr::mul(left, a, b_plus_c);

                bn254fr ab, ac, right;
                bn254fr::mul(ab, a, b);
                bn254fr::mul(ac, a, c);
                bn254fr::add(right, ab, ac);

                BOOST_TEST(left.data() == right.data());
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Copy / move semantics
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(copy_move_semantics) {
    bn254fr a(123u);

    // copy ctor
    bn254fr b = a;
    BOOST_TEST(b.data() == a.data());

    // copy assign
    bn254fr c(0u);
    c = a;
    BOOST_TEST(c.data() == a.data());

    // move ctor
    bn254fr d = bn254fr(456u);
    BOOST_TEST(d.data() == mpz_class(456));

    // move assign
    bn254fr e(0u);
    e = bn254fr(789u);
    BOOST_TEST(e.data() == mpz_class(789));

    // self-overwrite with integral to confirm operator=(I)
    e = 789u;
    BOOST_TEST(e.data() == mpz_class(789));
}

// -----------------------------------------------------------------------------
// Modulus boundary behavior
// -----------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(modulus_boundary_behavior) {
    const mpz_class& p = bn254fr::modulus();
    mpz_class p_minus_1 = p - 1;
    mpz_class p_minus_2 = p - 2;
    mpz_class p_plus_1 = p + 1;

    // canonical p-1
    bn254fr pm1(p_minus_1, /*reduce_modulus=*/true);
    BOOST_TEST(pm1.data() == p_minus_1);

    // (p-1) + (p-1) == p-2  (mod p) == -2 mod p
    {
        bn254fr sum;
        bn254fr::add(sum, pm1, pm1);
        BOOST_TEST(sum.data() == p_minus_2);
    }

    // p reduces to 0
    {
        bn254fr pelem(p, /*reduce_modulus=*/false);
        pelem.reduce();
        BOOST_TEST(pelem.data() == mpz_class(0));

        bn254fr pelem_auto(p, /*reduce_modulus=*/true);
        BOOST_TEST(pelem_auto.data() == mpz_class(0));
    }

    // p+1 reduces to 1
    {
        bn254fr p1elem(p_plus_1, /*reduce_modulus=*/false);
        p1elem.reduce();
        BOOST_TEST(p1elem.data() == mpz_class(1));

        bn254fr p1auto(p_plus_1, /*reduce_modulus=*/true);
        BOOST_TEST(p1auto.data() == mpz_class(1));
    }

    // (p-1) - (p-1) == 0
    {
        bn254fr diff;
        bn254fr::sub(diff, pm1, pm1);
        BOOST_TEST(diff.data() == mpz_class(0));
    }
}
