use cel::types::dynamic::{DynamicType, DynamicValue};
use cel::{ExecutionError, FunctionContext, Value};
use secrecy::{ExposeSecret, SecretString};

#[derive(Debug, Clone, Copy)]
pub struct SecretStringValue<'a>(&'a SecretString);

impl DynamicType for SecretStringValue<'_> {
	fn materialize(&self) -> Value<'_> {
		Value::String("<redacted>".into())
	}

	fn call_function<'a, 'rf>(
		&self,
		name: &str,
		ftx: &mut FunctionContext<'a, 'rf>,
	) -> Option<cel::ResolveResult<'a>>
	where
		Self: 'a,
	{
		match name {
			"unredacted" => {
				if !ftx.args.is_empty() {
					return Some(Err(ExecutionError::invalid_argument_count(
						0,
						ftx.args.len(),
					)));
				}
				Some(Ok(Value::String(self.0.expose_secret().into())))
			},
			_ => None,
		}
	}
}

pub fn secret_string_to_value(secret: &SecretString) -> Value<'_> {
	Value::Dynamic(DynamicValue::new_owned(SecretStringValue(secret)))
}
