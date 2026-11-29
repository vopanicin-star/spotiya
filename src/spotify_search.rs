use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};
use std::{
    io,
    path::{Path, PathBuf},
};

const CLIENT_ID: &str = "c441957821474b96bd84a6124da72935";
const REDIRECT_URI: &str = "http://127.0.0.1:8888/callback";
const AUTHORIZE_URL: &str = "https://accounts.spotify.com/authorize";

fn verifier() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn authorization_url(verifier: &str, state: &str) -> String {
    format!(
        "{AUTHORIZE_URL}?response_type=code&client_id={CLIENT_ID}&redirect_uri=http%3A%2F%2F127.0.0.1%3A8888%2Fcallback&code_challenge_method=S256&code_challenge={}&state={state}",
        challenge(verifier)
    )
}

fn token_path(state_dir: &Path) -> PathBuf {
    state_dir.join("spotify-search").join("refresh-token")
}

fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}

async fn receive_code(expected_state: &str) -> io::Result<String> {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:8888").await?;
    eprintln!("Ожидаю подтверждение Spotify на 127.0.0.1:8888...");

    let (mut stream, _) = listener.accept().await?;
    let mut request = vec![0u8; 8192];
    let size = stream.read(&mut request).await?;
    let request = String::from_utf8_lossy(&request[..size]);

    let first_line = request.lines().next().unwrap_or("");
    let target = first_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| invalid("Некорректный callback от Spotify"))?;

    let (path, query) = target
        .split_once('?')
        .ok_or_else(|| invalid("Spotify не вернул параметры авторизации"))?;

    if path != "/callback" {
        return Err(invalid("Unexpected OAuth callback path"));
    }

    let mut code = None;
    let mut received_state = None;
    let mut oauth_error = None;

    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            match key {
                "code" => code = Some(value.to_string()),
                "state" => received_state = Some(value.to_string()),
                "error" => oauth_error = Some(value.to_string()),
                _ => {}
            }
        }
    }

    let response = if oauth_error.is_some() {
        "Spotify authorization was denied. You can close this window."
    } else {
        "Spotify authorization received. You can close this window and return to Spotiya."
    };

    let body = format!(
        "<html><body><h2>{response}</h2></body></html>"
    );
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(reply.as_bytes()).await?;

    if let Some(error) = oauth_error {
        return Err(invalid(&format!("Spotify authorization failed: {error}")));
    }

    if received_state.as_deref() != Some(expected_state) {
        return Err(invalid("OAuth state не совпадает"));
    }

    code.ok_or_else(|| invalid("Spotify не вернул authorization code"))
}

#[derive(serde::Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
}

async fn exchange_code(code: &str, verifier: &str) -> io::Result<TokenResponse> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|_| invalid("Не удалось создать HTTPS-клиент"))?;

    let response = client
        .post("https://accounts.spotify.com/api/token")
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", CLIENT_ID),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .map_err(|_| invalid("Не удалось связаться с Spotify"))?;

    if !response.status().is_success() {
        return Err(invalid("Spotify отклонил обмен authorization code"));
    }

    response
        .json::<TokenResponse>()
        .await
        .map_err(|_| invalid("Spotify вернул некорректный ответ токена"))
}

fn store_refresh_token(state_dir: &Path, token: &str) -> io::Result<()> {
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };

    let dir = state_dir.join("spotify-search");
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;

    let path = token_path(state_dir);
    let temp = dir.join(format!(".refresh-{}", uuid::Uuid::new_v4()));

    let result: io::Result<()> = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        writeln!(file, "{token}")?;
        file.sync_all()?;
        fs::rename(&temp, &path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

pub async fn login(state_dir: &Path) -> io::Result<()> {
    let verifier = verifier();
    let state = uuid::Uuid::new_v4().simple().to_string();
    let url = authorization_url(&verifier, &state);

    println!("Открой эту ссылку в браузере на компьютере:");
    println!("\n{url}\n");
    println!("После подтверждения Spotify вернись сюда.");

    let code = receive_code(&state).await?;
    let tokens = exchange_code(&code, &verifier).await?;

    let refresh_token = tokens
        .refresh_token
        .ok_or_else(|| invalid("Spotify не выдал refresh token"))?;

    if tokens.access_token.is_empty() {
        return Err(invalid("Spotify вернул пустой access token"));
    }

    store_refresh_token(state_dir, &refresh_token)?;
    println!("Spotify: авторизация успешно сохранена.");
    Ok(())
}

pub fn configured(state_dir: &Path) -> bool {
    token_path(state_dir).is_file()
}

#[derive(serde::Deserialize)]
struct RefreshResponse {
    access_token: String,
    refresh_token: Option<String>,
}

async fn access_token(state_dir: &Path) -> io::Result<String> {
    let refresh_token = std::fs::read_to_string(token_path(state_dir))?;
    let refresh_token = refresh_token.trim();

    if refresh_token.is_empty() {
        return Err(invalid("Spotify refresh token пуст"));
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|_| invalid("Не удалось создать HTTPS-клиент"))?;

    let response = client
        .post("https://accounts.spotify.com/api/token")
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", CLIENT_ID),
        ])
        .send()
        .await
        .map_err(|_| invalid("Не удалось обновить токен Spotify"))?;

    if !response.status().is_success() {
        return Err(invalid("Spotify отклонил обновление токена; повтори авторизацию"));
    }

    let tokens = response
        .json::<RefreshResponse>()
        .await
        .map_err(|_| invalid("Spotify вернул некорректный ответ обновления"))?;

    if let Some(new_refresh_token) = tokens.refresh_token {
        store_refresh_token(state_dir, &new_refresh_token)?;
    }

    if tokens.access_token.is_empty() {
        return Err(invalid("Spotify вернул пустой access token"));
    }

    Ok(tokens.access_token)
}

#[derive(serde::Deserialize)]
struct SearchResponse {
    tracks: SearchTracks,
}

#[derive(serde::Deserialize)]
struct SearchTracks {
    items: Vec<SearchTrack>,
}

#[derive(serde::Deserialize)]
struct SearchTrack {
    uri: String,
}

pub async fn search_track(state_dir: &Path, query: &str) -> io::Result<String> {
    let query = query.trim();
    if query.is_empty() {
        return Err(invalid("Пустой поисковый запрос Spotify"));
    }

    let token = access_token(state_dir).await?;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|_| invalid("Не удалось создать HTTPS-клиент"))?;

    let response = client
        .get("https://api.spotify.com/v1/search")
        .bearer_auth(token)
        .query(&[
            ("q", query),
            ("type", "track"),
            ("limit", "5"),
        ])
        .send()
        .await
        .map_err(|_| invalid("Не удалось выполнить поиск Spotify"))?;

    if !response.status().is_success() {
        return Err(invalid("Spotify вернул ошибку поиска"));
    }

    let result = response
        .json::<SearchResponse>()
        .await
        .map_err(|_| invalid("Spotify вернул некорректный результат поиска"))?;

    result
        .tracks
        .items
        .into_iter()
        .find(|track| track.uri.starts_with("spotify:track:"))
        .map(|track| track.uri)
        .ok_or_else(|| invalid("Spotify ничего не нашёл по этому запросу"))
}
