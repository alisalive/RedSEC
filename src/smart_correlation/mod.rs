//! LLM-based unsupervised template detection and alert reduction.

pub mod detector;
pub mod difflib;
pub mod minhash;
pub mod reducer;

pub use detector::{AssignmentMap, TemplateAssignment, TemplateDetector};
pub use reducer::{AlertReducer, ReductionMetrics};
