//! Migrations that have shipped never change (A36.1). A database records
//! only how many migrations it has run, so an edit to one that already ran
//! somewhere is never applied there: the station's schema silently differs
//! from a fresh one. This keeps a fingerprint of each shipped migration's
//! SQL, and fails if one is edited, removed, or reordered.
//!
//! New migrations go on the end and need no entry here until they ship.
//! When a release ships, add its new migrations' hashes (the failure message
//! of `new_migrations_are_listed_once_shipped` prints them).

/// (migration number, FNV-1a 64 of its SQL with CRLF read as LF), for every
/// migration in a released build.
const SHIPPED: &[(usize, u64)] = &[
    (1, 0x1db6_c518_52a7_1b81),
    (2, 0xfe60_47f4_782b_bee8),
    (3, 0xee6a_2758_1f51_1f83),
    (4, 0x3c61_2142_2c64_15e7),
    (5, 0x7a6b_188f_2139_97e6),
    (6, 0xd156_f140_28c2_efce),
    (7, 0xc886_f254_2a6d_90ef),
    (8, 0x7990_d306_6b67_b1a0),
    (9, 0xed26_99cc_1a01_818b),
    (10, 0x872c_b6cf_d4bb_b493),
    (11, 0x10a5_cc63_604b_b940),
    (12, 0x0470_484a_f5eb_d5e4),
];

/// FNV-1a 64 over the SQL, with line endings normalized so a Windows
/// checkout hashes the same as a Linux one.
fn fingerprint(sql: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in sql.replace("\r\n", "\n").bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[test]
fn shipped_migrations_are_unchanged() {
    let migrations = ferrite_store::schema_migrations();
    assert!(
        migrations.len() >= SHIPPED.len(),
        "{} migrations, but {} have shipped: a shipped migration was removed",
        migrations.len(),
        SHIPPED.len()
    );
    for (i, &(number, expected)) in SHIPPED.iter().enumerate() {
        assert_eq!(number, i + 1, "SHIPPED must list migrations in order, from 1");
        let actual = fingerprint(migrations[i]);
        assert_eq!(
            actual, expected,
            "migration {number} has shipped and must not change (it is now {actual:#018x}); \
             put the change in a new migration instead"
        );
    }
}

/// Prints the entries a release would add, so updating SHIPPED is a copy.
/// It never fails: unreleased migrations may still change.
#[test]
fn new_migrations_are_listed_once_shipped() {
    let migrations = ferrite_store::schema_migrations();
    for (i, sql) in migrations.iter().enumerate().skip(SHIPPED.len()) {
        println!("unreleased: ({}, {:#018x}),", i + 1, fingerprint(sql));
    }
}

#[test]
fn the_fingerprint_ignores_line_endings_only() {
    assert_eq!(fingerprint("a;\r\nb;\r\n"), fingerprint("a;\nb;\n"));
    assert_ne!(fingerprint("a;\nb;\n"), fingerprint("a; b;\n"));
    // The published FNV-1a 64 test value for "a".
    assert_eq!(fingerprint("a"), 0xaf63_dc4c_8601_ec8c);
}
