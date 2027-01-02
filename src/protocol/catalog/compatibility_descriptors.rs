use super::*;

pub(super) const CASES: &[ProtocolCase] = &[
    compatibility_case(COMPAT_BUCKET_HEAD, ProtocolDomain::Bucket),
    compatibility_case(COMPAT_BUCKET_LIST_CREATE_DELETE, ProtocolDomain::Bucket),
    compatibility_regression_case(
        COMPAT_BUCKET_UNSUPPORTED_SUBRESOURCE_DELETE,
        ProtocolDomain::Bucket,
        NOT_IMPLEMENTED_VARIANTS,
    ),
    compatibility_regression_case(
        COMPAT_DELETE_OBJECTS_PRECONDITIONS,
        ProtocolDomain::CopyDelete,
        DEFAULT_SUCCESS_VARIANTS,
    ),
    compatibility_case(COMPAT_LIST_OBJECTS_BASIC, ProtocolDomain::Listing),
    compatibility_case(COMPAT_MULTI_OBJECT_DELETE, ProtocolDomain::CopyDelete),
    compatibility_regression_case(
        COMPAT_MULTIPART_CHECKSUM_ENFORCEMENT,
        ProtocolDomain::IntegrityEncryption,
        INVALID_REQUEST_VARIANTS,
    ),
    compatibility_regression_case(
        COMPAT_MULTIPART_SPARSE_TAIL_PART_READ,
        ProtocolDomain::Multipart,
        DEFAULT_SUCCESS_VARIANTS,
    ),
    compatibility_case(COMPAT_MULTIPART_UPLOAD_SMALL, ProtocolDomain::Multipart),
    compatibility_regression_case(
        COMPAT_OBJECT_CONDITIONAL_WRITES,
        ProtocolDomain::Object,
        PRECONDITION_FAILED_VARIANTS,
    ),
    compatibility_case(COMPAT_OBJECT_COPY_SAME_BUCKET, ProtocolDomain::CopyDelete),
    compatibility_case(COMPAT_OBJECT_PUT_GET_DELETE, ProtocolDomain::Object),
    ProtocolCase {
        variants: NO_SUCH_KEY_VARIANTS,
        ..compatibility_versioning_case()
    },
];
