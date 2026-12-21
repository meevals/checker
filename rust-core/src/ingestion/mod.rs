pub mod detect_format;
pub mod section_reader;
pub mod source;
pub mod vendor;

pub use detect_format::{detect_format, InputFormat};
pub use section_reader::{SectionKind, SectionReader};
pub use source::{open_source, BugreportSource, IngestionError};
pub use vendor::{Vendor, VendorProfile};
