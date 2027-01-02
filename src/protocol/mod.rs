// Copyright 2025 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

pub mod artifact_validation;
pub mod authorization;
mod cases;
pub mod catalog;
pub(crate) mod clients;
pub use clients::admin;
pub use clients::s3_express;
pub mod credentials;
pub(crate) mod fixture;
pub mod mint;
mod ports;
pub(crate) mod preflight;
pub mod reporting;
pub(crate) mod runner;
pub mod scheduler;
pub mod suite;
pub mod suite_plan;
pub mod suite_runner;
