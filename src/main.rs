mod auth;

use axum::{
    Router,
    body::Body,
    extract::{Json, State},
    http::{
        HeaderValue, Method, Request as HttpRequest, Response as HttpResponse, StatusCode, header,
    },
    middleware::from_fn,
    response::IntoResponse,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Pool, Row, Sqlite, sqlite::SqlitePoolOptions};
use tokio::net::TcpListener;

#[derive(Clone)]
struct AppState {
    db: Pool<Sqlite>,
}

#[derive(Deserialize)]
struct AuthPayload {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct AuthResponse {
    token: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();

    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite:./data.db".to_string());
    let db = SqlitePoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        )
        "#,
    )
    .execute(&db)
    .await?;

    let state = AppState { db };

    let allowed_origins = vec![
        "http://localhost:3000".to_string(),
        "https://lysa.euge.gay".to_string(),
    ];

    let app = Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/me", get(me))
        .layer(from_fn(
            move |req: HttpRequest<Body>, next: axum::middleware::Next| {
                let allowed = allowed_origins.clone();
                async move {
                    let origin_opt = req
                        .headers()
                        .get(header::ORIGIN)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());

                    if req.method() == Method::OPTIONS {
                        if let Some(origin) = origin_opt {
                            if allowed.iter().any(|a| a == &origin) {
                                let resp = HttpResponse::builder()
                                    .status(200)
                                    .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone())
                                    .header(
                                        header::ACCESS_CONTROL_ALLOW_METHODS,
                                        "GET,POST,OPTIONS",
                                    )
                                    .header(
                                        header::ACCESS_CONTROL_ALLOW_HEADERS,
                                        "content-type,authorization",
                                    )
                                    .header(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true")
                                    .body(Body::empty())
                                    .unwrap();
                                return resp;
                            }
                        }
                        return HttpResponse::builder()
                            .status(403)
                            .body(Body::empty())
                            .unwrap();
                    }

                    let mut response: HttpResponse<Body> = next.run(req).await;

                    if let Some(origin) = origin_opt {
                        if allowed.iter().any(|a| a == &origin) {
                            response.headers_mut().insert(
                                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                                HeaderValue::from_str(&origin).unwrap(),
                            );
                            response.headers_mut().insert(
                                header::ACCESS_CONTROL_ALLOW_METHODS,
                                HeaderValue::from_static("GET,POST,OPTIONS"),
                            );
                            response.headers_mut().insert(
                                header::ACCESS_CONTROL_ALLOW_HEADERS,
                                HeaderValue::from_static("content-type,authorization"),
                            );
                            response.headers_mut().insert(
                                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                                HeaderValue::from_static("true"),
                            );
                        }
                    }

                    response
                }
            },
        ))
        .with_state(state);

    let listener = TcpListener::bind("0.0.0.0:5000").await?;
    println!("Listening on {}", listener.local_addr()?);

    axum::serve(listener, app).await?;

    Ok(())
}

async fn register(
    State(state): State<AppState>,
    Json(payload): Json<AuthPayload>,
) -> impl IntoResponse {
    if payload.password.len() < 8 {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Password must be at least 8 characters".to_string(),
            }),
        )
            .into_response();
    }

    let hashed_password = match auth::hash_password(&payload.password) {
        Ok(hash) => hash,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to hash password".to_string(),
                }),
            )
                .into_response();
        }
    };

    let result = sqlx::query("INSERT INTO users (username, password_hash) VALUES (?, ?)")
        .bind(&payload.username)
        .bind(&hashed_password)
        .execute(&state.db)
        .await;

    match result {
        Ok(_) => (
            StatusCode::CREATED,
            Json(json!({ "message": "User created successfully" })),
        )
            .into_response(),
        Err(sqlx::Error::Database(db_err)) if db_err.is_unique_violation() => (
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "Username already exists".to_string(),
            }),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Database error".to_string(),
            }),
        )
            .into_response(),
    }
}

async fn login(
    State(state): State<AppState>,
    Json(payload): Json<AuthPayload>,
) -> impl IntoResponse {
    let row = sqlx::query("SELECT password_hash FROM users WHERE username = ?")
        .bind(&payload.username)
        .fetch_optional(&state.db)
        .await;

    let stored_hash: String = match row {
        Ok(Some(row)) => row.get("password_hash"),
        Ok(None) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Invalid username or password".to_string(),
                }),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Database error".to_string(),
                }),
            )
                .into_response();
        }
    };

    match auth::verify_password(&payload.password, &stored_hash) {
        Ok(true) => match auth::create_jwt(&payload.username) {
            Ok(token) => (StatusCode::OK, Json(AuthResponse { token })).into_response(),
            Err(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to create token".to_string(),
                }),
            )
                .into_response(),
        },
        _ => (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Invalid username or password".to_string(),
            }),
        )
            .into_response(),
    }
}

async fn me(headers: axum::http::HeaderMap) -> impl IntoResponse {
    let auth_header = headers.get("Authorization").and_then(|h| h.to_str().ok());

    match auth_header {
        Some(header) if header.starts_with("Bearer ") => {
            let token = &header[7..];
            match auth::verify_jwt(token) {
                Ok(claims) => (
                    StatusCode::OK,
                    Json(json!({ "message": format!("Hello, {}!", claims.sub), "claims": claims })),
                )
                    .into_response(),
                Err(_) => (
                    StatusCode::UNAUTHORIZED,
                    Json(ErrorResponse {
                        error: "Invalid token".to_string(),
                    }),
                )
                    .into_response(),
            }
        }
        _ => (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Missing Bearer token".to_string(),
            }),
        )
            .into_response(),
    }
}
