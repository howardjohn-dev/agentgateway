use std::fmt::Display;

use anyhow::anyhow;

pub trait ErrorContext<T> {
	fn ctx(self, msg: impl Display) -> anyhow::Result<T>;
}

impl<T, E: Display> ErrorContext<T> for Result<T, E> {
	fn ctx(self, msg: impl Display) -> anyhow::Result<T> {
		self.map_err(|err| anyhow!("{msg}: {err}"))
	}
}

impl<T> ErrorContext<T> for Option<T> {
	fn ctx(self, msg: impl Display) -> anyhow::Result<T> {
		self.ok_or_else(|| anyhow!("{msg}"))
	}
}
