//! Cluster, attribute and command IDs the commissioner uses.

#![allow(missing_docs)]

/// Global attribute FeatureMap.
pub const FEATURE_MAP: u32 = 0xFFFC;

pub mod descriptor {
    pub const ID: u32 = 0x001D;
    pub const DEVICE_TYPE_LIST: u32 = 0x0000;
    pub const SERVER_LIST: u32 = 0x0001;
    pub const PARTS_LIST: u32 = 0x0003;
    pub const TAG_LIST: u32 = 0x0004;
}

pub mod binding {
    pub const ID: u32 = 0x001E;
    pub const BINDING: u32 = 0x0000;
}

pub mod access_control {
    pub use weft_im::clusters::access_control::{ID, attr, cmd, feature};
}

pub mod basic_information {
    pub const ID: u32 = 0x0028;
    pub const VENDOR_ID: u32 = 0x0002;
    pub const PRODUCT_ID: u32 = 0x0004;
    pub const SOFTWARE_VERSION: u32 = 0x000A;
}

pub mod general_commissioning {
    pub const ID: u32 = 0x0030;
    pub const BREADCRUMB: u32 = 0x0000;
    pub const BASIC_COMMISSIONING_INFO: u32 = 0x0001;
    pub const REGULATORY_CONFIG: u32 = 0x0002;
    pub const LOCATION_CAPABILITY: u32 = 0x0003;
    pub const SUPPORTS_CONCURRENT_CONNECTION: u32 = 0x0004;
    pub const TC_ACCEPTED_VERSION: u32 = 0x0005;
    pub const TC_MIN_REQUIRED_VERSION: u32 = 0x0006;
    pub const TC_ACKNOWLEDGEMENTS: u32 = 0x0007;
    pub const TC_ACKNOWLEDGEMENTS_REQUIRED: u32 = 0x0008;
    pub const TC_UPDATE_DEADLINE: u32 = 0x0009;
    pub const IS_COMMISSIONING_WITHOUT_POWER: u32 = 0x000C;
    /// FeatureMap bit TC.
    pub const FEATURE_TC: u32 = 1 << 0;
    pub const ARM_FAIL_SAFE: u32 = 0x00;
    pub const ARM_FAIL_SAFE_RESPONSE: u32 = 0x01;
    pub const SET_REGULATORY_CONFIG: u32 = 0x02;
    pub const SET_REGULATORY_CONFIG_RESPONSE: u32 = 0x03;
    pub const COMMISSIONING_COMPLETE: u32 = 0x04;
    pub const COMMISSIONING_COMPLETE_RESPONSE: u32 = 0x05;
    pub const SET_TC_ACKNOWLEDGEMENTS: u32 = 0x06;
    pub const SET_TC_ACKNOWLEDGEMENTS_RESPONSE: u32 = 0x07;
}

pub mod network_commissioning {
    pub const ID: u32 = 0x0031;
    pub const NETWORKS: u32 = 0x0001;
    pub const SCAN_MAX_TIME_SECONDS: u32 = 0x0002;
    pub const CONNECT_MAX_TIME_SECONDS: u32 = 0x0003;
    pub const SCAN_NETWORKS: u32 = 0x00;
    pub const FEATURE_WIFI: u32 = 1 << 0;
    pub const FEATURE_THREAD: u32 = 1 << 1;
    pub const FEATURE_ETHERNET: u32 = 1 << 2;
    pub const ADD_OR_UPDATE_WIFI_NETWORK: u32 = 0x02;
    pub const ADD_OR_UPDATE_THREAD_NETWORK: u32 = 0x03;
    pub const REMOVE_NETWORK: u32 = 0x04;
    pub const NETWORK_CONFIG_RESPONSE: u32 = 0x05;
    pub const CONNECT_NETWORK: u32 = 0x06;
    pub const CONNECT_NETWORK_RESPONSE: u32 = 0x07;
}

pub mod administrator_commissioning {
    pub const ID: u32 = 0x003C;
    pub const WINDOW_STATUS: u32 = 0x0000;
    pub const OPEN_COMMISSIONING_WINDOW: u32 = 0x00;
    pub const OPEN_BASIC_COMMISSIONING_WINDOW: u32 = 0x01;
    pub const REVOKE_COMMISSIONING: u32 = 0x02;
}

pub mod operational_credentials {
    pub const ID: u32 = 0x003E;
    pub const NOCS: u32 = 0x0000;
    pub const FABRICS: u32 = 0x0001;
    pub const TRUSTED_ROOT_CERTIFICATES: u32 = 0x0004;
    pub const CURRENT_FABRIC_INDEX: u32 = 0x0005;
    pub const ATTESTATION_REQUEST: u32 = 0x00;
    pub const ATTESTATION_RESPONSE: u32 = 0x01;
    pub const CERTIFICATE_CHAIN_REQUEST: u32 = 0x02;
    pub const CERTIFICATE_CHAIN_RESPONSE: u32 = 0x03;
    pub const CSR_REQUEST: u32 = 0x04;
    pub const CSR_RESPONSE: u32 = 0x05;
    pub const ADD_NOC: u32 = 0x06;
    pub const UPDATE_NOC: u32 = 0x07;
    pub const NOC_RESPONSE: u32 = 0x08;
    pub const UPDATE_FABRIC_LABEL: u32 = 0x09;
    pub const REMOVE_FABRIC: u32 = 0x0A;
    pub const ADD_TRUSTED_ROOT_CERTIFICATE: u32 = 0x0B;
    pub const SIGN_VID_VERIFICATION_REQUEST: u32 = 0x0D;
    pub const SIGN_VID_VERIFICATION_RESPONSE: u32 = 0x0E;
}

pub mod time_synchronization {
    pub const ID: u32 = 0x0038;
    pub const TRUSTED_TIME_SOURCE: u32 = 0x0003;
    pub const DEFAULT_NTP: u32 = 0x0004;
    pub const FEATURE_TZ: u32 = 1 << 0;
    pub const FEATURE_NTPC: u32 = 1 << 1;
    pub const FEATURE_TSC: u32 = 1 << 3;
    pub const SET_UTC_TIME: u32 = 0x00;
    pub const SET_TRUSTED_TIME_SOURCE: u32 = 0x01;
    pub const SET_TIME_ZONE: u32 = 0x02;
    pub const SET_TIME_ZONE_RESPONSE: u32 = 0x03;
    pub const SET_DST_OFFSET: u32 = 0x04;
    pub const SET_DEFAULT_NTP: u32 = 0x05;
}

pub mod groupcast {
    pub const ID: u32 = 0x0065;
    pub const MEMBERSHIP: u32 = 0x0000;
    pub const JOIN_GROUP: u32 = 0x00;
    pub const LEAVE_GROUP: u32 = 0x01;
    pub const LEAVE_GROUP_RESPONSE: u32 = 0x02;
    pub const UPDATE_GROUP_KEY: u32 = 0x03;
    pub const CONFIGURE_AUXILIARY_ACL: u32 = 0x04;
}

pub mod account_login {
    pub const ID: u32 = 0x050E;
    pub const LOGIN: u32 = 0x02;
    pub const LOGOUT: u32 = 0x03;
    pub const LOGGED_OUT: u32 = 0x00;
}

pub mod content_app_observer {
    pub const ID: u32 = 0x0510;
    pub const CONTENT_APP_MESSAGE: u32 = 0x00;
    pub const CONTENT_APP_MESSAGE_RESPONSE: u32 = 0x01;
}
