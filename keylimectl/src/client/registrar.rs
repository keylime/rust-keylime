// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 Keylime Authors

//! Registrar client for communicating with the Keylime registrar
//!
//! This module provides a comprehensive client interface for interacting with the Keylime registrar service.
//! The registrar maintains a database of registered agents and their TPM public keys, serving as the
//! trusted authority for agent identity verification.
//!
//! # Features
//!
//! - **Agent Registry**: Manage agent registration and identity
//! - **TPM Key Management**: Store and retrieve TPM endorsement keys
//! - **Agent Discovery**: Search agents by UUID or EK hash
//! - **Resilient Communication**: Built-in retry logic and error handling
//! - **TLS Support**: Mutual TLS authentication with configurable certificates
//!
//! # Architecture
//!
//! The [`RegistrarClient`] wraps a [`ResilientClient`] from the keylime library,
//! providing automatic retries, exponential backoff, and proper error handling
//! for all registrar operations.
//!
//! # Agent Lifecycle
//!
//! 1. **Registration**: Agent registers with registrar, providing TPM keys
//! 2. **Verification**: Registrar validates TPM endorsement keys
//! 3. **Storage**: Agent identity and keys stored in database
//! 4. **Lookup**: Other services query registrar for agent information
//!
//! # Examples
//!
//! ```rust
//! use keylimectl::client::registrar::RegistrarClient;
//! use keylimectl::config::Config;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let config = Config::default();
//! let client = RegistrarClient::new(&config)?;
//!
//! // Get agent information from registrar
//! if let Some(agent) = client.get_agent("agent-uuid").await? {
//!     println!("Agent found: {:?}", agent);
//! }
//!
//! // List all registered agents
//! let agents = client.list_agents().await?;
//! println!("Found {} agents", agents["results"].as_object().unwrap().len()); //#[allow_ci]
//!
//! // Delete agent from registrar
//! let result = client.delete_agent("agent-uuid").await?;
//! println!("Agent deleted: {:?}", result);
//! # Ok(())
//! # }
//! ```

use crate::client::base::BaseClient;
use crate::config::Config;
use crate::error::{ErrorContext, KeylimectlError};
use keylime::version::KeylimeRegistrarVersion;
use log::{debug, info, warn};
use reqwest::{Method, StatusCode};
use serde_json::Value;

use crate::api_versions::{
    is_v3, negotiate_version_with_cap, parse_version, SUPPORTED_API_VERSIONS,
};

/// Response structure for version endpoint
#[derive(serde::Deserialize, Debug)]
struct Response<T> {
    #[allow(dead_code)]
    code: serde_json::Number,
    #[allow(dead_code)]
    status: String,
    results: T,
}

/// Client for communicating with the Keylime registrar service
///
/// The `RegistrarClient` provides a high-level interface for all registrar operations,
/// including agent registration, key management, and agent discovery. It handles
/// authentication, retries, and error processing automatically.
///
/// # Configuration
///
/// The client is configured through the [`Config`] struct, which specifies:
/// - Registrar service endpoint (IP and port)
/// - TLS certificate configuration
/// - Retry and timeout settings
///
/// # Database Operations
///
/// The registrar maintains a persistent database of:
/// - Agent UUIDs and metadata
/// - TPM endorsement keys (EK)
/// - TPM attestation identity keys (AIK)
/// - Agent registration timestamps
///
/// # Security Model
///
/// The registrar serves as the root of trust for agent identity:
/// - Validates TPM endorsement keys against known manufacturers
/// - Stores cryptographic proof of agent identity
/// - Prevents agent UUID collisions and spoofing
///
/// # Thread Safety
///
/// `RegistrarClient` is thread-safe and can be shared across multiple tasks
/// or threads using `Arc<RegistrarClient>`.
///
/// # Examples
///
/// ```rust
/// use keylimectl::client::registrar::RegistrarClient;
/// use keylimectl::config::Config;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let mut config = Config::default();
/// config.registrar.ip = "10.0.0.2".to_string();
/// config.registrar.port = 8891;
///
/// let client = RegistrarClient::new(&config)?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct RegistrarClient {
    base: BaseClient,
    api_version: String,
    supported_api_versions: Option<Vec<String>>,
    skip_version_cache: bool,
    version_cache_ttl: u64,
}

/// Builder for creating RegistrarClient instances with flexible configuration
///
/// The `RegistrarClientBuilder` provides a fluent interface for configuring
/// and creating `RegistrarClient` instances. It allows for optional API version
/// detection and custom API version specification.
///
/// # Examples
///
/// ```rust
/// use keylimectl::client::registrar::RegistrarClient;
/// use keylimectl::config::Config;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = Config::default();
///
/// // Create client with automatic version detection
/// let client = RegistrarClient::builder()
///     .config(&config)
///     .build()
///     .await?;
///
/// // Create client without version detection (for testing)
/// let client = RegistrarClient::builder()
///     .config(&config)
///     .skip_version_detection()
///     .build_sync()?;
///
/// // Create client with specific API version
/// let client = RegistrarClient::builder()
///     .config(&config)
///     .api_version("2.0")
///     .skip_version_detection()
///     .build_sync()?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct RegistrarClientBuilder<'a> {
    config: Option<&'a Config>,
}

impl<'a> RegistrarClientBuilder<'a> {
    /// Create a new builder instance
    pub fn new() -> Self {
        Self { config: None }
    }

    /// Set the configuration for the client
    pub fn config(mut self, config: &'a Config) -> Self {
        self.config = Some(config);
        self
    }

    /// Build the RegistrarClient with automatic API version detection
    ///
    /// This is the recommended way to create a client for production use,
    /// as it will automatically detect the optimal API version supported
    /// by the registrar service.
    pub async fn build(self) -> Result<RegistrarClient, KeylimectlError> {
        let config = self.config.ok_or_else(|| {
            KeylimectlError::validation(
                "Configuration is required for RegistrarClient",
            )
        })?;

        RegistrarClient::new(config).await
    }
}

impl<'a> Default for RegistrarClientBuilder<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistrarClient {
    /// Create a new builder for configuring a RegistrarClient
    ///
    /// This is the recommended way to create RegistrarClient instances,
    /// as it provides a flexible interface for configuration.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use keylimectl::client::registrar::RegistrarClient;
    /// use keylimectl::config::Config;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = Config::default();
    /// let client = RegistrarClient::builder()
    ///     .config(&config)
    ///     .build()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder() -> RegistrarClientBuilder<'static> {
        RegistrarClientBuilder::new()
    }
    /// Create a new registrar client with automatic API version detection
    ///
    /// Initializes a new `RegistrarClient` with the provided configuration and
    /// automatically detects the API version supported by the registrar service.
    /// This sets up the HTTP client with TLS configuration, retry logic,
    /// and connection pooling, then attempts to determine the optimal API version.
    ///
    /// # Arguments
    ///
    /// * `config` - Configuration containing registrar endpoint and TLS settings
    ///
    /// # Returns
    ///
    /// Returns a configured `RegistrarClient` with detected API version.
    ///
    /// # Errors
    ///
    /// This method can fail if:
    /// - TLS certificate files cannot be read
    /// - Certificate/key files are invalid
    /// - HTTP client initialization fails
    /// - Version detection fails (falls back to default version)
    ///
    /// # Examples
    ///
    /// ```rust
    /// use keylimectl::client::registrar::RegistrarClient;
    /// use keylimectl::config::Config;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = Config::default();
    /// let client = RegistrarClient::new(&config).await?;
    /// println!("Registrar client created for {}", config.registrar_base_url());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn new(config: &Config) -> Result<Self, KeylimectlError> {
        let mut client = Self::new_without_version_detection(config)?;

        if let Some(ref forced) = config.registrar.api_version {
            info!("Using forced registrar API version: {forced}");
            client.set_api_version(forced.clone());
            return Ok(client);
        }

        client.detect_api_version().await.map_err(|e| {
            KeylimectlError::Client(
                crate::client::error::ClientError::Configuration {
                    message: format!(
                        "Failed to detect registrar API version: {e}"
                    ),
                },
            )
        })?;

        Ok(client)
    }

    /// Create a new registrar client without API version detection
    ///
    /// Initializes a new `RegistrarClient` with the provided configuration
    /// using the default API version without attempting to detect the
    /// server's supported version. This is mainly useful for testing.
    ///
    /// # Arguments
    ///
    /// * `config` - Configuration containing registrar endpoint and TLS settings
    ///
    /// # Returns
    ///
    /// Returns a configured `RegistrarClient` with default API version.
    ///
    /// # Errors
    ///
    /// This method can fail if:
    /// - TLS certificate files cannot be read
    /// - Certificate/key files are invalid
    /// - HTTP client initialization fails
    pub(crate) fn new_without_version_detection(
        config: &Config,
    ) -> Result<Self, KeylimectlError> {
        let base_url = config.registrar_base_url();
        let base = BaseClient::new(base_url, config, None)
            .map_err(KeylimectlError::from)?;

        Ok(Self {
            base,
            api_version: crate::api_versions::DEFAULT_API_VERSION.to_string(),
            supported_api_versions: None,
            skip_version_cache: config.no_version_cache,
            version_cache_ttl: config.client.version_cache_ttl,
        })
    }

    /// Auto-detect and set the API version
    ///
    /// Attempts to determine the registrar's API version by first trying the `/version` endpoint.
    /// If that fails, it tries each supported API version from oldest to newest until one works.
    /// This follows the same pattern used in the rust-keylime agent's registrar client.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if version detection succeeded or failed gracefully.
    /// Returns `Err()` only for critical errors that prevent client operation.
    ///
    /// # Behavior
    ///
    /// 1. First tries `/version` endpoint to get current and supported versions
    /// 2. If `/version` fails, tries API versions from newest to oldest
    /// 3. On success, caches the detected version for future requests
    /// 4. On complete failure, leaves default version unchanged
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use keylimectl::client::registrar::RegistrarClient;
    /// # use keylimectl::config::Config;
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut client = RegistrarClient::new(&Config::default())?;
    ///
    /// // Detect API version manually if needed
    /// client.detect_api_version().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn detect_api_version(
        &mut self,
    ) -> Result<(), KeylimectlError> {
        use crate::client::version_cache;

        // Check persistent cache first (unless disabled)
        if !self.skip_version_cache && self.version_cache_ttl > 0 {
            if let Some(cached) = version_cache::lookup(
                &self.base.base_url,
                self.version_cache_ttl,
            ) {
                info!(
                    "Using cached API version {} for {} (detected at {}, cache TTL {}s)",
                    cached.api_version,
                    self.base.base_url,
                    cached.detected_at,
                    self.version_cache_ttl,
                );
                self.api_version = cached.api_version;
                self.supported_api_versions = cached.supported_versions;
                return Ok(());
            }
        }

        info!("Starting registrar API version detection");

        // Step 1: Try the /version endpoint first
        match self.get_registrar_api_version().await {
            Ok(version) => {
                info!("Registrar reports current API version: {version}");
                if let Some(ref supported) = self.supported_api_versions {
                    let (current_major, _) = parse_version(&version);
                    if let Some(negotiated) =
                        negotiate_version_with_cap(supported, current_major)
                    {
                        info!(
                            "Negotiated registrar API version: {negotiated} (capped by current_version major {current_major})"
                        );
                        self.api_version = negotiated.to_string();
                        self.cache_detected_version();
                        return Ok(());
                    }
                    warn!("No mutually supported version found (remote: {supported:?}, cap: major {current_major}), falling back to version probing");
                } else {
                    info!("Using registrar-reported API version: {version}");
                    self.api_version = version;
                    self.cache_detected_version();
                    return Ok(());
                }
            }
            #[cfg(feature = "api-v3")]
            Err(KeylimectlError::Api { status: 410, .. }) => {
                info!("/version endpoint returned 410 Gone - push mode registrar, falling back to v2-first probing");
            }
            Err(e) => {
                debug!("Failed to get version from /version endpoint ({e}), falling back to version probing");
            }
        }

        // Step 3: Fall back to testing each version individually.
        // Try v2 versions first (newest to oldest), then v3 as a last resort.
        // This avoids probing /v3.0/ on hybrid registrars where v3 handlers
        // are incomplete and would return 500.
        info!("Falling back to individual version testing (v2 first)");
        let v2_first_iter: Vec<&&str> = SUPPORTED_API_VERSIONS
            .iter()
            .rev()
            .filter(|v| !is_v3(v))
            .chain(SUPPORTED_API_VERSIONS.iter().rev().filter(|v| is_v3(v)))
            .collect();
        for &api_version in &v2_first_iter {
            debug!("Testing registrar API version {api_version}");

            let version_works = if api_version.starts_with("3.") {
                #[cfg(feature = "api-v3")]
                {
                    self.test_api_version_v3(api_version).await.is_ok()
                }
                #[cfg(not(feature = "api-v3"))]
                {
                    false
                }
            } else {
                #[cfg(feature = "api-v2")]
                {
                    self.test_api_version(api_version).await.is_ok()
                }
                #[cfg(not(feature = "api-v2"))]
                {
                    false
                }
            };

            if version_works {
                info!("Successfully detected registrar API version: {api_version}");
                self.api_version = api_version.to_string();
                self.cache_detected_version();
                return Ok(());
            }
        }

        // If all versions failed, continue with default version
        warn!(
            "Could not detect registrar API version, using default: {}",
            self.api_version
        );
        Ok(())
    }

    pub(crate) fn set_api_version(&mut self, version: String) {
        self.api_version = version;
    }

    /// Store the current API version in the persistent cache.
    fn cache_detected_version(&self) {
        use crate::client::version_cache;

        if self.skip_version_cache || self.version_cache_ttl == 0 {
            return;
        }

        info!(
            "Caching detected API version {} for {}",
            self.api_version, self.base.base_url
        );
        version_cache::store(
            &self.base.base_url,
            &self.api_version,
            self.supported_api_versions.clone(),
        );
    }

    /// Get the registrar API version from the '/version' endpoint
    async fn get_registrar_api_version(
        &mut self,
    ) -> Result<String, KeylimectlError> {
        let url = format!("{}/version", self.base.base_url);

        info!("Requesting registrar API version from {url}");

        debug!("GET {url}");

        let response = self
            .base
            .client
            .get_request(Method::GET, &url)
            .send()
            .await
            .with_context(|| {
                "Failed to send version request to registrar".to_string()
            })?;

        if !response.status().is_success() {
            return Err(KeylimectlError::api_error(
                response.status().as_u16(),
                "Registrar does not support the /version endpoint"
                    .to_string(),
                None,
            ));
        }

        let resp: Response<KeylimeRegistrarVersion> =
            response.json().await.with_context(|| {
                "Failed to parse version response from registrar".to_string()
            })?;

        self.supported_api_versions =
            Some(resp.results.supported_versions.clone());
        Ok(resp.results.current_version)
    }

    /// Test if a specific API version v3.0+ works by testing the versioned root endpoint
    /// In API v3.0+, the /version endpoint was removed, so we test endpoint availability directly
    #[cfg(feature = "api-v3")]
    async fn test_api_version_v3(
        &self,
        api_version: &str,
    ) -> Result<(), KeylimectlError> {
        let url = format!("{}/v{}/", self.base.base_url, api_version);

        debug!("Testing registrar API version {api_version} with root endpoint: {url}");

        let response = self
            .base
            .client
            .get_request(Method::GET, &url)
            .send()
            .await
            .with_context(|| {
                format!("Failed to test API version {api_version}")
            })?;

        if response.status().is_success() {
            Ok(())
        } else {
            Err(KeylimectlError::api_error(
                response.status().as_u16(),
                format!("API version {api_version} not supported"),
                None,
            ))
        }
    }

    /// Test if a specific API version v2.x works by making a simple request
    #[cfg(feature = "api-v2")]
    async fn test_api_version(
        &self,
        api_version: &str,
    ) -> Result<(), KeylimectlError> {
        let url = format!("{}/v{}/agents/", self.base.base_url, api_version);

        debug!("Testing registrar API version {api_version} with URL: {url}");

        let response = self
            .base
            .client
            .get_request(Method::GET, &url)
            .send()
            .await
            .with_context(|| {
                format!("Failed to test API version {api_version}")
            })?;

        if response.status().is_success() {
            Ok(())
        } else {
            Err(KeylimectlError::api_error(
                response.status().as_u16(),
                format!("API version {api_version} not supported"),
                None,
            ))
        }
    }

    /// Get agent information from the registrar
    ///
    /// Retrieves agent registration information and TPM keys from the registrar.
    /// This is the primary method for looking up agent identity and cryptographic
    /// credentials stored during registration.
    ///
    /// # Arguments
    ///
    /// * `agent_uuid` - Unique identifier for the agent
    ///
    /// # Returns
    ///
    /// Returns `Some(Value)` containing agent registration data if found,
    /// or `None` if the agent is not registered.
    ///
    /// # Agent Data Format
    ///
    /// The returned data includes:
    /// ```json
    /// {
    ///     "aik_tpm": "base64-encoded-aik",
    ///     "ek_tpm": "base64-encoded-ek",
    ///     "ekcert": "base64-encoded-ek-certificate",
    ///     "ip": "192.168.1.100",
    ///     "port": 9002,
    ///     "regcount": 1,
    ///     "active": true
    /// }
    /// ```
    ///
    /// # Key Components
    ///
    /// - `aik_tpm`: Attestation Identity Key (AIK) public portion
    /// - `ek_tpm`: Endorsement Key (EK) public portion
    /// - `ekcert`: EK certificate from TPM manufacturer
    /// - `regcount`: Number of times agent has registered
    /// - `active`: Whether agent is currently active
    ///
    /// # Errors
    ///
    /// This method can fail if:
    /// - Agent UUID format is invalid
    /// - Network communication fails
    /// - Registrar service returns an error
    ///
    /// # Examples
    ///
    /// ```rust
    /// use keylimectl::client::registrar::RegistrarClient;
    ///
    /// # async fn example(client: &RegistrarClient) -> Result<(), Box<dyn std::error::Error>> {
    /// match client.get_agent("550e8400-e29b-41d4-a716-446655440000").await? {
    ///     Some(agent) => {
    ///         println!("Agent IP: {}", agent["ip"]);
    ///         println!("Registration count: {}", agent["regcount"]);
    ///         println!("Active: {}", agent["active"]);
    ///     }
    ///     None => println!("Agent not registered with registrar"),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_agent(
        &self,
        agent_uuid: &str,
    ) -> Result<Option<Value>, KeylimectlError> {
        crate::client::base::validate_agent_id(agent_uuid)?;
        debug!("Getting agent {agent_uuid} from registrar");

        let url = format!(
            "{}/v{}/agents/{}",
            self.base.base_url, self.api_version, agent_uuid
        );

        debug!("GET {url}");

        let response = self
            .base
            .client
            .get_request(Method::GET, &url)
            .send()
            .await
            .with_context(|| {
                "Failed to send get agent request to registrar".to_string()
            })?;

        match response.status() {
            StatusCode::OK => {
                let json_response: Value = self
                    .base
                    .handle_response(response)
                    .await
                    .map_err(KeylimectlError::from)?;

                // Extract agent data from registrar response format
                // The registrar API returns agent data directly in "results", not nested under agent UUID
                if let Some(results) = json_response.get("results") {
                    Ok(Some(results.clone()))
                } else {
                    Ok(Some(json_response))
                }
            }
            StatusCode::NOT_FOUND => Ok(None),
            _ => {
                let error_response: Result<Value, KeylimectlError> = self
                    .base
                    .handle_response(response)
                    .await
                    .map_err(KeylimectlError::from);
                match error_response {
                    Ok(_) => Ok(None),
                    Err(e) => Err(e),
                }
            }
        }
    }

    /// Delete an agent from the registrar
    ///
    /// Removes an agent's registration and all associated cryptographic
    /// materials from the registrar database. This is typically done
    /// when decommissioning an agent.
    ///
    /// # Arguments
    ///
    /// * `agent_uuid` - Unique identifier for the agent to remove
    ///
    /// # Returns
    ///
    /// Returns the registrar's response confirming deletion.
    ///
    /// # Behavior
    ///
    /// - Removes agent UUID from registrar database
    /// - Deletes all stored TPM keys (EK, AIK)
    /// - Removes EK certificate and metadata
    /// - Marks agent as inactive/deleted
    /// - Gracefully handles requests for non-existent agents
    ///
    /// # Security Implications
    ///
    /// - Agent cannot re-register with same UUID until database cleanup
    /// - TPM keys are permanently removed from trust database
    /// - Verifier will no longer trust agent identity
    ///
    /// # Errors
    ///
    /// This method can fail if:
    /// - Agent UUID format is invalid
    /// - Network communication fails
    /// - Registrar service returns an error
    /// - Database constraints prevent deletion
    ///
    /// # Examples
    ///
    /// ```rust
    /// use keylimectl::client::registrar::RegistrarClient;
    ///
    /// # async fn example(client: &RegistrarClient) -> Result<(), Box<dyn std::error::Error>> {
    /// let result = client.delete_agent("550e8400-e29b-41d4-a716-446655440000").await?;
    /// println!("Agent removed from registrar: {:?}", result);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn delete_agent(
        &self,
        agent_uuid: &str,
    ) -> Result<Value, KeylimectlError> {
        crate::client::base::validate_agent_id(agent_uuid)?;
        debug!("Deleting agent {agent_uuid} from registrar");

        let url = format!(
            "{}/v{}/agents/{}",
            self.base.base_url, self.api_version, agent_uuid
        );

        debug!("DELETE {url}");

        let response = self
            .base
            .client
            .get_request(Method::DELETE, &url)
            .send()
            .await
            .with_context(|| {
                "Failed to send delete agent request to registrar".to_string()
            })?;

        self.base
            .handle_response(response)
            .await
            .map_err(KeylimectlError::from)
    }

    /// List all agents registered with the registrar
    ///
    /// Retrieves a comprehensive list of all agents in the registrar database.
    /// This provides an overview of the entire agent population and their
    /// registration status.
    ///
    /// # Returns
    ///
    /// Returns a JSON object containing all registered agents:
    /// ```json
    /// {
    ///     "results": {
    ///         "agent-uuid-1": {
    ///             "ip": "192.168.1.100",
    ///             "port": 9002,
    ///             "regcount": 1,
    ///             "active": true,
    ///             "aik_tpm": "base64-encoded-aik",
    ///             "ek_tpm": "base64-encoded-ek"
    ///         },
    ///         ...
    ///     }
    /// }
    /// ```
    ///
    /// # Use Cases
    ///
    /// - Infrastructure inventory and monitoring
    /// - Agent deployment verification
    /// - Security auditing and compliance
    /// - Bulk operations planning
    ///
    /// # Performance Considerations
    ///
    /// - Response size grows with agent count
    /// - May include large cryptographic keys
    /// - Consider pagination for very large deployments
    /// - Use filtering options when available
    ///
    /// # Errors
    ///
    /// This method can fail if:
    /// - Network communication fails
    /// - Registrar service returns an error
    /// - Database query fails
    /// - Response payload exceeds size limits
    ///
    /// # Examples
    ///
    /// ```rust
    /// use keylimectl::client::registrar::RegistrarClient;
    ///
    /// # async fn example(client: &RegistrarClient) -> Result<(), Box<dyn std::error::Error>> {
    /// let agents = client.list_agents().await?;
    ///
    /// if let Some(results) = agents["results"].as_object() {
    ///     println!("Found {} registered agents:", results.len());
    ///     for (uuid, info) in results {
    ///         let active = info["active"].as_bool().unwrap_or(false);
    ///         let status = if active { "active" } else { "inactive" };
    ///         println!("  {}: {} ({}:{})", uuid, status, info["ip"], info["port"]);
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    /// Get the detected API version
    pub fn api_version(&self) -> &str {
        &self.api_version
    }

    /// List all agents registered with the registrar
    pub async fn list_agents(&self) -> Result<Value, KeylimectlError> {
        debug!("Listing agents on registrar");

        let url =
            format!("{}/v{}/agents/", self.base.base_url, self.api_version);

        let response = self
            .base
            .client
            .get_request(Method::GET, &url)
            .send()
            .await
            .with_context(|| {
                "Failed to send list agents request to registrar".to_string()
            })?;

        self.base
            .handle_response(response)
            .await
            .map_err(KeylimectlError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::base::BaseClient;
    use crate::config::{
        AgentConfig, ClientConfig, RegistrarConfig, TlsConfig,
    };
    use serde_json::json;

    /// Create a test configuration for registrar
    fn create_test_config() -> Config {
        Config {
            loaded_from: None,
            cli_overrides: crate::config::CliOverrides::default(),
            no_version_cache: false,
            verifier: crate::config::VerifierConfig::default(),
            registrar: RegistrarConfig {
                ip: "127.0.0.1".to_string(),
                port: 8891,
                api_version: None,
            },
            tls: TlsConfig {
                client_cert: None,
                client_key: None,
                client_key_password: None,
                trusted_ca: vec![],
                verify_server_cert: false, // Disable for testing
                enable_agent_mtls: true,
                accept_invalid_hostnames: true,
            },
            client: ClientConfig {
                timeout: 30,
                retry_interval: 1.0,
                exponential_backoff: true,
                max_retries: 3,
                version_cache_ttl: 86400,
            },
            agent: AgentConfig::default(),
            tpm: crate::config::TpmConfig::default(),
        }
    }

    #[test]
    fn test_registrar_client_new() {
        let config = create_test_config();
        let result = RegistrarClient::new_without_version_detection(&config);

        assert!(result.is_ok());
        let client = result.unwrap(); //#[allow_ci]
        assert_eq!(client.base.base_url, "https://127.0.0.1:8891");
        assert_eq!(
            client.api_version,
            crate::api_versions::DEFAULT_API_VERSION
        );
    }

    #[test]
    fn test_registrar_client_new_with_custom_port() {
        let mut config = create_test_config();
        config.registrar.port = 9000;

        let result = RegistrarClient::new_without_version_detection(&config);
        assert!(result.is_ok());

        let client = result.unwrap(); //#[allow_ci]
        assert_eq!(client.base.base_url, "https://127.0.0.1:9000");
    }

    #[test]
    fn test_registrar_client_new_with_ipv6() {
        let mut config = create_test_config();
        config.registrar.ip = "::1".to_string();

        let result = RegistrarClient::new_without_version_detection(&config);
        assert!(result.is_ok());

        let client = result.unwrap(); //#[allow_ci]
        assert_eq!(client.base.base_url, "https://[::1]:8891");
    }

    #[test]
    fn test_registrar_client_new_with_bracketed_ipv6() {
        let mut config = create_test_config();
        config.registrar.ip = "[2001:db8::1]".to_string();

        let result = RegistrarClient::new_without_version_detection(&config);
        assert!(result.is_ok());

        let client = result.unwrap(); //#[allow_ci]
        assert_eq!(client.base.base_url, "https://[2001:db8::1]:8891");
    }

    #[test]
    fn test_create_http_client_with_invalid_cert_files() {
        let mut config = create_test_config();
        config.tls.client_cert = Some("/nonexistent/cert.pem".to_string());
        config.tls.client_key = Some("/nonexistent/key.pem".to_string());

        let result = BaseClient::create_http_client(&config);
        // Should fail because cert files don't exist
        assert!(result.is_err());

        let error = result.unwrap_err();
        assert!(error.to_string().contains("Certificate file error"));
    }

    #[test]
    fn test_config_validation() {
        let config = create_test_config();

        // Test that our test config is valid
        assert!(config.validate().is_ok());

        // Test base URL generation
        assert_eq!(config.registrar_base_url(), "https://127.0.0.1:8891");
    }

    #[test]
    fn test_base_url_construction() {
        // Test IPv4 with custom port
        let mut config = create_test_config();
        config.registrar.ip = "10.0.0.5".to_string();
        config.registrar.port = 9500;

        let client =
            RegistrarClient::new_without_version_detection(&config).unwrap(); //#[allow_ci]
        assert_eq!(client.base.base_url, "https://10.0.0.5:9500");

        // Test IPv6
        config.registrar.ip = "2001:db8:85a3::8a2e:370:7334".to_string();
        config.registrar.port = 8891;

        let client =
            RegistrarClient::new_without_version_detection(&config).unwrap(); //#[allow_ci]
        assert_eq!(
            client.base.base_url,
            "https://[2001:db8:85a3::8a2e:370:7334]:8891"
        );
    }

    // Error handling tests
    mod error_tests {
        use super::*;

        #[test]
        fn test_api_error_handling() {
            // Test different types of API errors that registrar might return
            let not_found_error = KeylimectlError::api_error(
                404,
                "Agent not found".to_string(),
                Some(json!({"error": "Agent UUID not in registrar"})),
            );

            assert_eq!(not_found_error.error_code(), "API_ERROR");
            assert!(!not_found_error.is_retryable()); // 404 should not be retryable

            let server_error = KeylimectlError::api_error(
                500,
                "Database connection failed".to_string(),
                None,
            );

            assert!(server_error.is_retryable()); // 500 should be retryable
        }

        #[test]
        fn test_agent_not_found_error() {
            let error =
                KeylimectlError::agent_not_found("test-uuid", "registrar");

            assert_eq!(error.error_code(), "AGENT_NOT_FOUND");
            assert!(!error.is_retryable());

            let json_output = error.to_json();
            assert_eq!(json_output["code"], 404);
            assert_eq!(
                json_output["results"]["error_type"],
                "AGENT_NOT_FOUND"
            );
            assert_eq!(
                json_output["results"]["details"]["agent_uuid"],
                "test-uuid"
            );
            assert_eq!(
                json_output["results"]["details"]["service"],
                "registrar"
            );
        }
    }

    // Configuration edge cases
    mod config_tests {
        use super::*;

        #[test]
        fn test_multiple_trusted_ca() {
            let mut config = create_test_config();
            config.tls.trusted_ca = vec![
                "/path/to/ca1.pem".to_string(),
                "/path/to/ca2.pem".to_string(),
            ];

            // Client creation should succeed even with non-existent CA files
            // (they're only validated when actually used)
            let result =
                RegistrarClient::new_without_version_detection(&config);
            assert!(result.is_ok());
        }
    }

    // Integration-style tests (commented out as they require running services)
    /*
    #[tokio::test]
    async fn test_get_agent_integration() {
        let config = create_test_config();
        let client = RegistrarClient::new_without_version_detection(&config).unwrap(); //#[allow_ci]

        // This would require a running registrar service
        // let result = client.get_agent("test-agent-uuid").await;
        // Should handle both Some(agent) and None cases
    }

    #[tokio::test]
    async fn test_list_agents_integration() {
        let config = create_test_config();
        let client = RegistrarClient::new_without_version_detection(&config).unwrap(); //#[allow_ci]

        // This would require a running registrar service
        // let result = client.list_agents().await;
        // assert!(result.is_ok());
        //
        // let agents = result.unwrap(); //#[allow_ci]
        // assert!(agents.get("results").is_some());
    }

    #[tokio::test]
    async fn test_delete_agent_integration() {
        let config = create_test_config();
        let client = RegistrarClient::new_without_version_detection(&config).unwrap(); //#[allow_ci]

        // This would require a running registrar service
        // let result = client.delete_agent("test-agent-uuid").await;
        // Should handle successful deletion
    }
    */

    // API Version Detection Tests
    mod api_version_tests {
        use super::*;
        use keylime::version::KeylimeRegistrarVersion;

        #[test]
        fn test_supported_api_versions_constant() {
            // Test that the constant contains expected versions based on enabled features
            assert!(!SUPPORTED_API_VERSIONS.is_empty());

            #[cfg(all(feature = "api-v2", feature = "api-v3"))]
            assert_eq!(
                SUPPORTED_API_VERSIONS,
                &["2.0", "2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "3.0"]
            );

            #[cfg(all(feature = "api-v2", not(feature = "api-v3")))]
            assert_eq!(
                SUPPORTED_API_VERSIONS,
                &["2.0", "2.1", "2.2", "2.3", "2.4", "2.5", "2.6"]
            );

            #[cfg(all(not(feature = "api-v2"), feature = "api-v3"))]
            assert_eq!(SUPPORTED_API_VERSIONS, &["3.0"]);

            // Verify versions are in ascending order (oldest to newest)
            for i in 1..SUPPORTED_API_VERSIONS.len() {
                let prev: f32 =
                    SUPPORTED_API_VERSIONS[i - 1].parse().unwrap(); //#[allow_ci]
                let curr: f32 = SUPPORTED_API_VERSIONS[i].parse().unwrap(); //#[allow_ci]
                assert!(
                    prev < curr,
                    "API versions should be in ascending order"
                );
            }
        }

        #[test]
        fn test_response_structure_deserialization() {
            let json_str = r#"{
                "code": 200,
                "status": "OK",
                "results": {
                    "current_version": "2.1",
                    "supported_versions": ["2.0", "2.1", "2.2", "3.0"]
                }
            }"#;

            let response: Result<Response<KeylimeRegistrarVersion>, _> =
                serde_json::from_str(json_str);

            assert!(response.is_ok());
            let response = response.unwrap(); //#[allow_ci]
            assert_eq!(response.results.current_version, "2.1");
            assert_eq!(
                response.results.supported_versions,
                vec!["2.0", "2.1", "2.2", "3.0"]
            );
        }

        #[test]
        fn test_api_version_iteration_order() {
            // Test that iter().rev() gives us newest to oldest as expected
            let versions: Vec<&str> =
                SUPPORTED_API_VERSIONS.iter().rev().copied().collect();

            // Should be newest first (last element of ascending array)
            assert_eq!(
                versions[0],
                *SUPPORTED_API_VERSIONS.last().unwrap() //#[allow_ci]
            );

            // Verify it's actually newest to oldest
            for i in 1..versions.len() {
                let prev: f32 = versions[i - 1].parse().unwrap(); //#[allow_ci]
                let curr: f32 = versions[i].parse().unwrap(); //#[allow_ci]
                assert!(
                    prev > curr,
                    "Reversed iteration should give newest to oldest"
                );
            }
        }

        #[test]
        fn test_version_string_parsing() {
            // Test that our version strings can be parsed as valid version numbers
            for version in SUPPORTED_API_VERSIONS {
                let parsed: Result<f32, _> = version.parse();
                assert!(
                    parsed.is_ok(),
                    "Version string '{version}' should parse as number"
                );

                let num = parsed.unwrap(); //#[allow_ci]
                assert!(num >= 1.0, "Version should be >= 1.0");
                assert!(num < 10.0, "Version should be reasonable");
            }
        }

        #[test]
        fn test_base_url_construction_with_different_versions() {
            let config = create_test_config();
            let mut client =
                RegistrarClient::new_without_version_detection(&config)
                    .unwrap(); //#[allow_ci]

            // Test URL construction with different API versions
            for version in SUPPORTED_API_VERSIONS {
                client.api_version = version.to_string();

                // Simulate how URLs would be constructed in actual methods
                let expected_pattern = format!("/v{version}/agents/");
                let test_url = format!(
                    "{}/v{}/agents/test-uuid",
                    client.base.base_url, client.api_version
                );

                assert!(test_url.contains(&expected_pattern));
                assert!(test_url.contains(&client.base.base_url));
                assert!(test_url.contains("test-uuid"));
            }
        }

        #[test]
        #[allow(clippy::const_is_empty)]
        fn test_version_constants_consistency() {
            // Ensure our constants are consistent with expected patterns
            assert!(!SUPPORTED_API_VERSIONS.is_empty()); // Known constant value

            // All supported versions should be valid version strings
            for version in SUPPORTED_API_VERSIONS {
                assert!(!version.is_empty());
                assert!(version
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '.'));
                assert!(version.contains('.'));
            }
        }

        #[test]
        fn test_version_endpoint_url_construction() {
            let config = create_test_config();
            let client =
                RegistrarClient::new_without_version_detection(&config)
                    .unwrap(); //#[allow_ci]

            // Test version endpoint URL construction
            let version_url = format!("{}/version", client.base.base_url);

            assert!(version_url.contains("/version"));
            assert!(version_url.starts_with("https://"));
            assert!(version_url.contains("8891")); // Default port

            // Should not contain /v{version}/ for version endpoint
            assert!(!version_url.contains("/v2."));
        }

        #[test]
        fn test_agents_endpoint_url_construction() {
            let config = create_test_config();
            let mut client =
                RegistrarClient::new_without_version_detection(&config)
                    .unwrap(); //#[allow_ci]

            // Test agents endpoint URL construction for different versions
            for version in SUPPORTED_API_VERSIONS {
                client.api_version = version.to_string();
                let agents_url = format!(
                    "{}/v{}/agents/",
                    client.base.base_url, client.api_version
                );

                assert!(agents_url.contains(&format!("/v{version}/agents/")));
                assert!(agents_url.starts_with("https://"));
                assert!(agents_url.ends_with("/agents/"));
            }
        }
    }
}
