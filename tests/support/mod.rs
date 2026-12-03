//! Recorded GitHub API responses, served either in-process or by a local HTTP server.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

use anyhow::Result;
use repo_hygiene::github_api::{Response, Transport};
use serde_json::Value;

struct Route {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

#[derive(Clone)]
pub struct Fixtures {
    base: String,
    routes: Arc<HashMap<String, Value>>,
}

impl Fixtures {
    /// Loads `tests/fixtures/github/<name>.json`. `{base}` in headers becomes `base`.
    pub fn load(name: &str, base: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/github")
            .join(format!("{name}.json"));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let mut file: Value = serde_json::from_str(&text).unwrap();
        let routes = file["routes"].take();
        Self {
            base: base.to_string(),
            routes: Arc::new(serde_json::from_value(routes).unwrap()),
        }
    }

    fn route(&self, path_and_query: &str) -> Route {
        let Some(entry) = self.routes.get(path_and_query) else {
            panic!("no recorded response for {path_and_query}");
        };
        let headers = entry["headers"]
            .as_object()
            .map(|h| {
                h.iter()
                    .map(|(k, v)| {
                        (
                            k.to_lowercase(),
                            v.as_str().unwrap().replace("{base}", &self.base),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let body = match &entry["body"] {
            Value::String(raw) => raw.clone(),
            other => other.to_string(),
        };
        Route {
            status: entry["status"].as_u64().unwrap() as u16,
            headers,
            body,
        }
    }
}

impl Transport for Fixtures {
    fn get(&self, url: &str, _accept: &str) -> Result<Response> {
        let path = url.strip_prefix(&self.base).unwrap_or(url);
        let route = self.route(path);
        Ok(Response {
            status: route.status,
            body: route.body,
            link: route.headers.get("link").cloned(),
            rate_limit_remaining: route
                .headers
                .get("x-ratelimit-remaining")
                .and_then(|v| v.parse().ok()),
            rate_limit_reset: route
                .headers
                .get("x-ratelimit-reset")
                .and_then(|v| v.parse().ok()),
        })
    }
}

pub struct Server {
    pub url: String,
    /// Lowercased request header lines (`name: value`) of every request, in order.
    pub requests: Arc<Mutex<Vec<Vec<String>>>>,
}

/// Serves the fixtures on 127.0.0.1 until the test process exits.
pub fn serve(name: &str) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let fixtures = Fixtures::load(name, &url);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let mut headers = Vec::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                headers.push(line.trim().to_lowercase());
            }
            seen.lock().unwrap().push(headers);
            let target = request_line.split_whitespace().nth(1).unwrap_or("/");
            let route = fixtures.route(target);
            let mut head = format!(
                "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                route.status,
                route.body.len()
            );
            for (name, value) in &route.headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            let _ = write!(stream, "{head}\r\n{}", route.body);
        }
    });
    Server { url, requests }
}
