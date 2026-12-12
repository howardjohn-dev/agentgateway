//! Decode the parts of OpenAI Realtime events used for guardrails and usage reporting.

use async_openai::types::realtime::{
	RealtimeClientEvent, RealtimeConversationItem, RealtimeConversationItemMessage,
	RealtimeResponseUsage, RealtimeServerEvent, UserMessageContent,
};

use crate::LLMResponse;

pub fn user_text(payload: &[u8]) -> Option<String> {
	let RealtimeClientEvent::ConversationItemCreate(create) =
		serde_json::from_str(str::from_utf8(payload).ok()?).ok()?
	else {
		return None;
	};
	let RealtimeConversationItem::Message(RealtimeConversationItemMessage::User(message)) =
		create.item
	else {
		return None;
	};
	let mut text = String::new();
	for content in message.content {
		if let UserMessageContent::InputText(input) = content {
			text.push_str(&input.text);
			text.push(' ');
		}
	}
	(!text.is_empty()).then_some(text)
}

pub enum ServerEvent {
	TextDelta(String),
	TextDone,
	Usage(RealtimeResponseUsage),
}

pub fn server_event(payload: &[u8]) -> Option<ServerEvent> {
	match serde_json::from_str(str::from_utf8(payload).ok()?).ok()? {
		RealtimeServerEvent::ResponseOutputTextDelta(event) => {
			Some(ServerEvent::TextDelta(event.delta))
		},
		RealtimeServerEvent::ResponseOutputTextDone(_) => Some(ServerEvent::TextDone),
		RealtimeServerEvent::ResponseDone(event) => event.response.usage.map(ServerEvent::Usage),
		_ => None,
	}
}

impl From<RealtimeResponseUsage> for LLMResponse {
	fn from(usage: RealtimeResponseUsage) -> Self {
		Self {
			input_tokens: Some(usage.input_tokens as u64),
			output_tokens: Some(usage.output_tokens as u64),
			total_tokens: Some(usage.total_tokens as u64),
			cached_input_tokens: usage
				.input_token_details
				.and_then(|d| d.cached_tokens)
				.map(u64::from),
			..Default::default()
		}
	}
}
