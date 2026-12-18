//! The Verhoeff check digit of the Manual Pairing Code (5.1.4.1).

const D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const INV: [u8; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

fn digits(s: &str) -> Option<Vec<u8>> {
    s.bytes()
        .map(|b| b.is_ascii_digit().then(|| b - b'0'))
        .collect()
}

/// The Verhoeff check digit for a string of decimal digits, or `None` if
/// it holds anything else.
pub fn check_digit(s: &str) -> Option<char> {
    let ds = digits(s)?;
    let c = ds.iter().rev().enumerate().fold(0u8, |c, (i, &d)| {
        D[c as usize][P[(i + 1) % 8][d as usize] as usize]
    });
    Some((b'0' + INV[c as usize]) as char)
}

/// Whether a string of digits ends in its correct Verhoeff check digit.
pub fn verhoeff_valid(s: &str) -> bool {
    let Some(ds) = digits(s) else { return false };
    !ds.is_empty()
        && ds.iter().rev().enumerate().fold(0u8, |c, (i, &d)| {
            D[c as usize][P[i % 8][d as usize] as usize]
        }) == 0
}
