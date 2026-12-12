use std::borrow::Cow;

use http::uri::PathAndQuery;
use url::form_urlencoded;

use crate::{HeaderValue, Request, Uri, header};

pub fn iter_request_cookies<'a>(req: &'a Request) -> impl Iterator<Item = cookie::Cookie<'a>> + 'a {
	req
		.headers()
		.get_all(header::COOKIE)
		.into_iter()
		.filter_map(|value| value.to_str().ok())
		.flat_map(move |header_value| {
			cookie::Cookie::split_parse(Cow::Borrowed(header_value)).filter_map(Result::ok)
		})
}

pub fn read_request_cookie<'a>(req: &'a Request, name: &str) -> Option<Cow<'a, str>> {
	for cookie in iter_request_cookies(req) {
		if cookie.name() == name {
			return Some(Cow::Owned(cookie.value().to_owned()));
		}
	}
	None
}

pub fn strip_request_cookies_by_prefix(req: &mut Request, prefix: &str) {
	if !req
		.headers()
		.get_all(header::COOKIE)
		.iter()
		.any(|v| v.to_str().map_or(true, |v| v.contains(prefix)))
	{
		return;
	}
	let preserved: Vec<String> = iter_request_cookies(req)
		.filter(|cookie| !cookie.name().starts_with(prefix))
		.map(|cookie| cookie.to_string())
		.collect();

	req.headers_mut().remove(header::COOKIE);
	if !preserved.is_empty() {
		let hv =
			HeaderValue::from_str(&preserved.join("; ")).expect("re-joined cookie header is valid");
		req.headers_mut().insert(header::COOKIE, hv);
	}
}

pub fn query_parameter<'a>(uri: &'a Uri, name: &str) -> Option<Cow<'a, str>> {
	for (key, value) in form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()) {
		if key == name {
			return Some(value);
		}
	}
	None
}

pub fn modify_query_parameters<S, R, KSet, VSet, KRemove>(
	uri: &mut Uri,
	query_parameters_to_set: S,
	query_parameters_to_remove: R,
) -> anyhow::Result<()>
where
	S: IntoIterator<Item = (KSet, VSet)>,
	R: IntoIterator<Item = KRemove>,
	KSet: AsRef<str>,
	VSet: AsRef<str>,
	KRemove: AsRef<str>,
{
	let query_parameters_to_set = query_parameters_to_set
		.into_iter()
		.map(|(key, value)| (key.as_ref().to_owned(), value.as_ref().to_owned()))
		.collect::<Vec<_>>();
	let query_parameters_to_remove = query_parameters_to_remove
		.into_iter()
		.map(|key| key.as_ref().to_owned())
		.collect::<Vec<_>>();

	if query_parameters_to_set.is_empty() && query_parameters_to_remove.is_empty() {
		return Ok(());
	}

	let mut parts = std::mem::take(uri).into_parts();
	let path = parts
		.path_and_query
		.as_ref()
		.map(|pq| pq.path())
		.filter(|path| !path.is_empty())
		.unwrap_or("/");
	let query = parts
		.path_and_query
		.as_ref()
		.and_then(|pq| pq.query())
		.unwrap_or_default();
	let mut pairs = form_urlencoded::parse(query.as_bytes())
		.map(|(key, value)| (key.into_owned(), value.into_owned()))
		.collect::<Vec<_>>();

	for (key, value) in query_parameters_to_set {
		pairs.retain(|(current_key, _)| current_key != &key);
		pairs.push((key, value));
	}

	if !query_parameters_to_remove.is_empty() {
		pairs.retain(|(key, _)| {
			!query_parameters_to_remove
				.iter()
				.any(|remove| remove == key)
		});
	}

	let mut updated = form_urlencoded::Serializer::new(String::new());
	for (key, value) in pairs {
		updated.append_pair(&key, &value);
	}

	let updated = updated.finish();
	let new_path: Result<PathAndQuery, _> = if updated.is_empty() {
		path.to_string()
	} else {
		format!("{path}?{updated}")
	}
	.parse();
	match new_path {
		Ok(p) => {
			parts.path_and_query = Some(p);
			*uri = Uri::from_parts(parts)?;
			Ok(())
		},
		Err(e) => {
			// Just a backup, in the event that somehow our new param was invalid we still set the URI
			// so its not wiped out
			*uri = Uri::from_parts(parts)?;
			Err(e.into())
		},
	}
}

pub fn modify_req(
	req: &mut Request,
	f: impl FnOnce(&mut ::http::request::Parts) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
	let nreq = std::mem::take(req);
	let (mut head, body) = nreq.into_parts();
	f(&mut head)?;
	*req = Request::from_parts(head, body);
	Ok(())
}

pub fn modify_req_uri(
	req: &mut Request,
	f: impl FnOnce(&mut http::uri::Parts) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
	let mut parts = req.uri().clone().into_parts();
	f(&mut parts)?;
	let uri = Uri::from_parts(parts)?;
	*req.uri_mut() = uri;
	Ok(())
}

/// Replaces the path of `uri`, keeping its query.
pub fn set_path_keep_query(uri: &mut http::uri::Parts, mut path: String) -> anyhow::Result<()> {
	if let Some(query) = uri.path_and_query.as_ref().and_then(|pq| pq.query()) {
		path.push('?');
		path.push_str(query);
	}
	uri.path_and_query = Some(PathAndQuery::from_maybe_shared(path)?);
	Ok(())
}
