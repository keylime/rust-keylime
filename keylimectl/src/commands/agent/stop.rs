// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 Keylime Authors

//! Agent stop command

use crate::client::factory;
use crate::commands::error::CommandError;
use crate::output::OutputHandler;
use serde_json::{json, Value};

/// Stop (pause) attestation for an agent
///
/// In v2 pull mode, sends PUT /agents/:id/stop to halt active polling without
/// deleting the agent. The agent can be resumed with `agent reactivate`.
///
/// In v3 push mode, sets accept_attestations: false via PATCH, causing the
/// verifier to reject new attestation sessions from the agent.
pub(super) async fn stop_agent(
    agent_id: &str,
    output: &OutputHandler,
) -> Result<Value, CommandError> {
    if agent_id.is_empty() {
        return Err(CommandError::invalid_parameter(
            "agent_id",
            "Agent ID cannot be empty".to_string(),
        ));
    }

    output.info(format!("Stopping agent {agent_id}"));

    let verifier_client = factory::get_verifier().await.map_err(|e| {
        CommandError::connection_error("verifier", e.to_string())
    })?;
    let response =
        verifier_client.stop_agent(agent_id).await.map_err(|e| {
            CommandError::resource_error(
                "verifier",
                format!("Failed to stop agent: {e}"),
            )
        })?;

    output.info(format!("Agent {agent_id} successfully stopped"));

    Ok(json!({
        "status": "success",
        "message": format!("Agent {agent_id} stopped successfully"),
        "agent_id": agent_id,
        "results": crate::client::base::normalize_keylime_response(response)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::OutputHandler;

    #[test]
    fn test_stop_agent_rejects_empty_id() {
        let output = OutputHandler::new(
            crate::OutputFormat::Json,
            false,
            crate::ColorMode::Never,
        );
        let rt = tokio::runtime::Runtime::new().unwrap(); //#[allow_ci]
        let result = rt.block_on(stop_agent("", &output));
        assert!(result.is_err());
        let err = result.unwrap_err(); //#[allow_ci]
        assert!(
            err.to_string().contains("empty"),
            "Expected 'empty' in error: {err}"
        );
    }
}
