//! Money (7.19.2.18), CurrencyStruct (7.19.2.51) and PriceStruct
//! (7.19.2.54).
//!
//! A money amount is an int64 that means nothing without the currency it is
//! in: [`Price`] keeps the two together, and its arithmetic is fixed point,
//! with results rescaled to the currency's DecimalPoints instead of changing
//! them.

use weft_tlv::{Element, Tag, Value};

use super::types::{Constraint, DataType, Field, Kind, StructDef, t};

static CURRENCY_CODE: DataType = t::UINT16.constrained(Constraint::Max(999));
static DECIMAL_POINTS: DataType = t::UINT8;
static MONEY: DataType = t::MONEY;
static CURRENCY_TYPE: DataType = DataType {
    kind: Kind::Struct(&CURRENCY_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};

static CURRENCY_FIELDS: [Field; 2] = [
    Field {
        id: 0,
        name: "Currency",
        ty: &CURRENCY_CODE,
        conformance: "M",
        fabric_sensitive: false,
    },
    Field {
        id: 1,
        name: "DecimalPoints",
        ty: &DECIMAL_POINTS,
        conformance: "M",
        fabric_sensitive: false,
    },
];

/// CurrencyStruct (7.19.2.51).
pub static CURRENCY_STRUCT: StructDef = StructDef {
    name: "CurrencyStruct",
    fields: &CURRENCY_FIELDS,
    fabric_scoped: false,
};

static PRICE_FIELDS: [Field; 2] = [
    Field {
        id: 0,
        name: "Amount",
        ty: &MONEY,
        conformance: "M",
        fabric_sensitive: false,
    },
    Field {
        id: 1,
        name: "Currency",
        ty: &CURRENCY_TYPE,
        conformance: "M",
        fabric_sensitive: false,
    },
];

/// PriceStruct (7.19.2.54).
pub static PRICE_STRUCT: StructDef = StructDef {
    name: "PriceStruct",
    fields: &PRICE_FIELDS,
    fabric_scoped: false,
};

/// The numeric currency codes of ISO 4217 (list one, current funds), with
/// their alphabetic codes, in numeric order.
pub const ISO_4217: &[(u16, &str)] = &[
    (8, "ALL"),
    (12, "DZD"),
    (32, "ARS"),
    (36, "AUD"),
    (44, "BSD"),
    (48, "BHD"),
    (50, "BDT"),
    (51, "AMD"),
    (52, "BBD"),
    (60, "BMD"),
    (64, "BTN"),
    (68, "BOB"),
    (72, "BWP"),
    (84, "BZD"),
    (90, "SBD"),
    (96, "BND"),
    (104, "MMK"),
    (108, "BIF"),
    (116, "KHR"),
    (124, "CAD"),
    (132, "CVE"),
    (136, "KYD"),
    (144, "LKR"),
    (152, "CLP"),
    (156, "CNY"),
    (170, "COP"),
    (174, "KMF"),
    (188, "CRC"),
    (192, "CUP"),
    (203, "CZK"),
    (208, "DKK"),
    (214, "DOP"),
    (222, "SVC"),
    (230, "ETB"),
    (232, "ERN"),
    (238, "FKP"),
    (242, "FJD"),
    (262, "DJF"),
    (270, "GMD"),
    (292, "GIP"),
    (320, "GTQ"),
    (324, "GNF"),
    (328, "GYD"),
    (332, "HTG"),
    (340, "HNL"),
    (344, "HKD"),
    (348, "HUF"),
    (352, "ISK"),
    (356, "INR"),
    (360, "IDR"),
    (364, "IRR"),
    (368, "IQD"),
    (376, "ILS"),
    (388, "JMD"),
    (392, "JPY"),
    (396, "XAD"),
    (398, "KZT"),
    (400, "JOD"),
    (404, "KES"),
    (408, "KPW"),
    (410, "KRW"),
    (414, "KWD"),
    (417, "KGS"),
    (418, "LAK"),
    (422, "LBP"),
    (426, "LSL"),
    (430, "LRD"),
    (434, "LYD"),
    (446, "MOP"),
    (454, "MWK"),
    (458, "MYR"),
    (462, "MVR"),
    (480, "MUR"),
    (484, "MXN"),
    (496, "MNT"),
    (498, "MDL"),
    (504, "MAD"),
    (512, "OMR"),
    (516, "NAD"),
    (524, "NPR"),
    (532, "XCG"),
    (533, "AWG"),
    (548, "VUV"),
    (554, "NZD"),
    (558, "NIO"),
    (566, "NGN"),
    (578, "NOK"),
    (586, "PKR"),
    (590, "PAB"),
    (598, "PGK"),
    (600, "PYG"),
    (604, "PEN"),
    (608, "PHP"),
    (634, "QAR"),
    (643, "RUB"),
    (646, "RWF"),
    (654, "SHP"),
    (682, "SAR"),
    (690, "SCR"),
    (702, "SGD"),
    (704, "VND"),
    (706, "SOS"),
    (710, "ZAR"),
    (728, "SSP"),
    (748, "SZL"),
    (752, "SEK"),
    (756, "CHF"),
    (760, "SYP"),
    (764, "THB"),
    (776, "TOP"),
    (780, "TTD"),
    (784, "AED"),
    (788, "TND"),
    (800, "UGX"),
    (807, "MKD"),
    (818, "EGP"),
    (826, "GBP"),
    (834, "TZS"),
    (840, "USD"),
    (858, "UYU"),
    (860, "UZS"),
    (882, "WST"),
    (886, "YER"),
    (901, "TWD"),
    (924, "ZWG"),
    (925, "SLE"),
    (926, "VED"),
    (927, "UYW"),
    (928, "VES"),
    (929, "MRU"),
    (930, "STN"),
    (933, "BYN"),
    (934, "TMT"),
    (936, "GHS"),
    (938, "SDG"),
    (940, "UYI"),
    (941, "RSD"),
    (943, "MZN"),
    (944, "AZN"),
    (946, "RON"),
    (947, "CHE"),
    (948, "CHW"),
    (949, "TRY"),
    (950, "XAF"),
    (951, "XCD"),
    (952, "XOF"),
    (953, "XPF"),
    (955, "XBA"),
    (956, "XBB"),
    (957, "XBC"),
    (958, "XBD"),
    (959, "XAU"),
    (960, "XDR"),
    (961, "XAG"),
    (962, "XPT"),
    (963, "XTS"),
    (964, "XPD"),
    (965, "XUA"),
    (967, "ZMW"),
    (968, "SRD"),
    (969, "MGA"),
    (970, "COU"),
    (971, "AFN"),
    (972, "TJS"),
    (973, "AOA"),
    (976, "CDF"),
    (977, "BAM"),
    (978, "EUR"),
    (979, "MXV"),
    (980, "UAH"),
    (981, "GEL"),
    (984, "BOV"),
    (985, "PLN"),
    (986, "BRL"),
    (990, "CLF"),
    (994, "XSU"),
    (997, "USN"),
    (999, "XXX"),
];

/// Whether `code` is an ISO 4217 numeric currency code (7.19.2.52).
pub fn is_currency_code(code: u16) -> bool {
    ISO_4217.binary_search_by_key(&code, |&(n, _)| n).is_ok()
}

/// A currency and the number of digits after the decimal point in amounts
/// of it (CurrencyStruct, 7.19.2.51).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Currency {
    /// The ISO 4217 numeric code (7.19.2.52).
    pub currency: u16,
    /// Digits to the right of the decimal point (7.19.2.53).
    pub decimal_points: u8,
}

impl Currency {
    /// A currency, if `currency` is an ISO 4217 numeric code.
    pub fn new(currency: u16, decimal_points: u8) -> Option<Self> {
        is_currency_code(currency).then_some(Self {
            currency,
            decimal_points,
        })
    }

    /// The ISO 4217 alphabetic code.
    pub fn alpha(&self) -> Option<&'static str> {
        ISO_4217
            .binary_search_by_key(&self.currency, |&(n, _)| n)
            .ok()
            .map(|i| ISO_4217[i].1)
    }

    /// As a TLV structure.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            Element {
                tag: Tag::Context(0),
                value: Value::Unsigned(self.currency.into()),
            },
            Element {
                tag: Tag::Context(1),
                value: Value::Unsigned(self.decimal_points.into()),
            },
        ])
    }

    /// From a TLV structure; `None` if a field is missing or out of range,
    /// or the code is not an ISO 4217 one.
    pub fn from_value(v: &Value) -> Option<Self> {
        let currency = u16::try_from(unsigned(field(v, 0)?)?).ok()?;
        let decimal_points = u8::try_from(unsigned(field(v, 1)?)?).ok()?;
        Self::new(currency, decimal_points)
    }
}

/// An amount of money in a currency (PriceStruct, 7.19.2.54).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Price {
    /// The amount, in units of 10^-DecimalPoints of the currency
    /// (7.19.2.18, 7.19.2.55).
    pub amount: i64,
    /// The currency of the amount (7.19.2.56).
    pub currency: Currency,
}

impl Price {
    /// As a TLV structure.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            Element {
                tag: Tag::Context(0),
                value: Value::Signed(self.amount),
            },
            Element {
                tag: Tag::Context(1),
                value: self.currency.to_value(),
            },
        ])
    }

    /// From a TLV structure; `None` if it does not hold a valid price.
    pub fn from_value(v: &Value) -> Option<Self> {
        let amount = match field(v, 0)? {
            Value::Signed(n) => *n,
            Value::Unsigned(n) => i64::try_from(*n).ok()?,
            _ => return None,
        };
        Some(Self {
            amount,
            currency: Currency::from_value(field(v, 1)?)?,
        })
    }

    /// The sum, in this price's currency structure: `other` is rescaled to
    /// its DecimalPoints. `None` for another currency, or on overflow.
    pub fn checked_add(self, other: Price) -> Option<Price> {
        self.combine(other, |a, b| a.checked_add(b))
    }

    /// The difference, under the rules of [`Price::checked_add`].
    pub fn checked_sub(self, other: Price) -> Option<Price> {
        self.combine(other, |a, b| a.checked_sub(b))
    }

    /// The price times `numerator / denominator`, in fixed point, rounded
    /// half away from zero to the currency's DecimalPoints. `None` for a
    /// zero denominator or on overflow.
    pub fn checked_mul_ratio(self, numerator: i64, denominator: i64) -> Option<Price> {
        let product = i128::from(self.amount).checked_mul(numerator.into())?;
        let amount = div_round(product, denominator.into())?;
        Some(Price {
            amount: i64::try_from(amount).ok()?,
            currency: self.currency,
        })
    }

    /// The same amount in `currency`, which must be the same currency:
    /// the amount is rescaled to its DecimalPoints.
    pub fn rescaled(self, currency: Currency) -> Option<Price> {
        if currency.currency != self.currency.currency {
            return None;
        }
        Some(Price {
            amount: rescale(
                self.amount,
                self.currency.decimal_points,
                currency.decimal_points,
            )?,
            currency,
        })
    }

    fn combine(self, other: Price, op: impl Fn(i64, i64) -> Option<i64>) -> Option<Price> {
        let other = other.rescaled(self.currency)?;
        Some(Price {
            amount: op(self.amount, other.amount)?,
            currency: self.currency,
        })
    }
}

/// An amount with `from` decimal points expressed with `to`, rounded half
/// away from zero. `None` on overflow.
pub fn rescale(amount: i64, from: u8, to: u8) -> Option<i64> {
    let a = i128::from(amount);
    let r = if to >= from {
        let k = u32::from(to - from);
        // |amount| < 10^19: any nonzero amount overflows past 10^19.
        if k > 19 {
            return (amount == 0).then_some(0);
        }
        a.checked_mul(10i128.pow(k))?
    } else {
        let k = u32::from(from - to);
        // Past 10^19 every int64 rounds to zero.
        if k > 19 {
            0
        } else {
            div_round(a, 10i128.pow(k))?
        }
    };
    i64::try_from(r).ok()
}

/// `n / d` rounded half away from zero.
fn div_round(n: i128, d: i128) -> Option<i128> {
    if d == 0 {
        return None;
    }
    let q = n / d;
    let r = n % d;
    if r.checked_abs()?.checked_mul(2)? >= d.checked_abs()? {
        Some(q + if (n < 0) == (d < 0) { 1 } else { -1 })
    } else {
        Some(q)
    }
}

fn field(v: &Value, id: u8) -> Option<&Value> {
    match v {
        Value::Structure(m) => m
            .iter()
            .find(|e| e.tag == Tag::Context(id))
            .map(|e| &e.value),
        _ => None,
    }
}

fn unsigned(v: &Value) -> Option<u64> {
    match v {
        Value::Unsigned(n) => Some(*n),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USD: u16 = 840;
    const EUR: u16 = 978;
    const JPY: u16 = 392;

    fn price(amount: i64, currency: u16, dp: u8) -> Price {
        Price {
            amount,
            currency: Currency::new(currency, dp).unwrap(),
        }
    }

    // Currency codes are ISO 4217 numeric codes; DecimalPoints is the
    // number of digits after the decimal point.
    // req: CORE-7.19.2.52-001, CORE-7.19.2.52-002, CORE-7.19.2.53-001
    #[test]
    fn currencies() {
        assert!(ISO_4217.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(ISO_4217.iter().all(|&(n, _)| n <= 999));
        assert_eq!(Currency::new(USD, 2).unwrap().alpha(), Some("USD"));
        assert_eq!(Currency::new(EUR, 2).unwrap().alpha(), Some("EUR"));
        assert_eq!(Currency::new(JPY, 0).unwrap().alpha(), Some("JPY"));
        assert_eq!(Currency::new(999, 0).unwrap().alpha(), Some("XXX"));
        // Not a code, and beyond the field's max.
        assert_eq!(Currency::new(1, 2), None);
        assert_eq!(Currency::new(1000, 2), None);
        let c = Currency::new(USD, 4).unwrap();
        assert_eq!(Currency::from_value(&c.to_value()), Some(c));
        let bad = Value::Structure(vec![
            Element {
                tag: Tag::Context(0),
                value: Value::Unsigned(2),
            },
            Element {
                tag: Tag::Context(1),
                value: Value::Unsigned(2),
            },
        ]);
        assert_eq!(Currency::from_value(&bad), None);
    }

    // A money amount goes with a currency structure: 1015 is 0.1015 USD
    // with four decimal points, 10.15 EUR with two, 1015 JPY with none.
    // req: CORE-7.19.2.18-001, CORE-7.19.2.55-001, CORE-7.19.2.56-001
    #[test]
    fn prices() {
        for p in [
            price(1015, USD, 4),
            price(1015, EUR, 2),
            price(1015, JPY, 0),
        ] {
            assert_eq!(Price::from_value(&p.to_value()), Some(p));
        }
        // 0.1015 USD is 10.15 cents.
        assert_eq!(
            price(1015, USD, 4).rescaled(Currency::new(USD, 2).unwrap()),
            Some(price(10, USD, 2))
        );
        // An amount alone, or a structure without its currency, is no price.
        let alone = Value::Structure(vec![Element {
            tag: Tag::Context(0),
            value: Value::Signed(1015),
        }]);
        assert_eq!(Price::from_value(&alone), None);
    }

    // Fixed point arithmetic; results keep the currency structure's
    // DecimalPoints, the other operand being rescaled.
    // req: CORE-7.19.2.18-002, CORE-7.19.2.18-003
    #[test]
    fn arithmetic() {
        let a = price(1015, USD, 2); // 10.15
        let b = price(12_345, USD, 4); // 1.2345
        assert_eq!(a.checked_add(b), Some(price(1138, USD, 2))); // 11.38
        assert_eq!(b.checked_add(a), Some(price(113_845, USD, 4)));
        assert_eq!(a.checked_sub(b), Some(price(892, USD, 2))); // 8.92
        // Another currency is not added.
        assert_eq!(a.checked_add(price(1, EUR, 2)), None);
        // A third of 10.15, and a half cent rounding away from zero.
        assert_eq!(a.checked_mul_ratio(1, 3), Some(price(338, USD, 2)));
        assert_eq!(
            price(5, USD, 2).checked_mul_ratio(1, 2),
            Some(price(3, USD, 2))
        );
        assert_eq!(
            price(-5, USD, 2).checked_mul_ratio(1, 2),
            Some(price(-3, USD, 2))
        );
        assert_eq!(a.checked_mul_ratio(1, 0), None);
        // Overflow is refused, not wrapped.
        assert_eq!(price(i64::MAX, USD, 2).checked_add(price(1, USD, 2)), None);
        assert_eq!(rescale(i64::MAX, 0, 2), None);
        assert_eq!(rescale(1, 0, 25), None);
        assert_eq!(rescale(0, 0, 25), Some(0));
        assert_eq!(rescale(i64::MAX, 200, 0), Some(0));
        assert_eq!(rescale(-15, 1, 0), Some(-2));
    }
}
