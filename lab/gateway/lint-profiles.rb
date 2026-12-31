#!/usr/bin/env ruby
# frozen_string_literal: true
#
# Structural lint for the Ferrum Anvil gateway lab profiles (the supported ferrum-edge releases,
# v1.7.0 (the default pin), v1.6.0, v1.5.0, v1.4.0, v1.2.0, v1.1.0 and v1.0.1). Pre-1.0 releases (0.9.x) are retired; the
# lists below cover the keys accepted by all of them (including the v1.0.0 strict-config closure that
# removed passive health-check no-ops). v1.1.0 adds and removes no operator config field or plugin
# config key (its OpenAPI changes only descriptions; see docs/audit/gateway-1.1.0-delta.md).
# v1.2.0 removes none of the listed keys and adds some (among them the passive health-check keys
# min_health_percent, consecutive_gateway_errors, consecutive_local_origin_failures and
# split_external_local_origin_errors, #7609); v1.0.1 and v1.1.0 refuse those, so profiles do not use
# them. It also requires `config` on an enabled plugin of ten more kinds (#7953); every profile sets
# it. See docs/audit/gateway-1.2.0-delta.md. v1.4.0 removes none of the listed keys; its two new
# plugin config keys since v1.2.0 (cache_verified_tokens and redis_local_copy_max_bytes, both from
# v1.3.0) are refused by the earlier releases, so profiles do not use them. v1.5.0, v1.6.0 and
# v1.7.0 add and remove no operator config field or plugin config key.
#
# Why this exists: `ferrum-edge validate` rejects unknown keys on GatewayConfig, Proxy,
# Consumer, PluginConfig and Upstream (serde deny_unknown_fields), and every plugin used here
# rejects unknown `config` keys. But circuit_breaker, retry, health_checks(.active/.passive)
# and upstream targets are LENIENT: a misspelled key there is silently ignored and the lab
# silently misconfigures. This script checks every key against field lists copied from the
# v0.9.5 source (the field sets below are identical in v0.9.7 and v0.9.8 and still accepted at v0.9.9
# and v0.9.10/v0.9.11/v0.9.14/v0.9.15/v0.9.20; source re-checked when each was added),
# plus proxy/plugin association rules and resource_counts.
#
# Field lists: src/config/types.rs @ v0.9.5 (structs Proxy 2609, Consumer 3025,
# PluginConfig 3053, Upstream 1826, UpstreamTarget 1204, ActiveHealthCheck 1448,
# PassiveHealthCheck 1527, CircuitBreakerConfig 2225, RetryConfig 2294, GatewayConfig 3200);
# @ v0.9.7 the same structs are at 2646, 3073, 3101, 1843, 1217, 1463, 1542, 2262, 2331, 3252;
# src/config/types.rs is byte-identical at v0.9.8. v0.9.9 only adds Proxy fields
# (allow_path_parameters, websocket_permessage_deflate) that older releases reject, so profiles did
# not use them while those releases were supported. v0.9.10 changes no config struct or plugin key set
# (only ai_prompt_shield, ai_transcript_audit, mcp_gateway and the MCP JSON-RPC helpers differ, in
# request handling). v0.9.11 changes TLS material admission, not these field/key lists;
# the lab uses PEM paths and a generated random OIDC session key. Runtime config validation
# and original profile assertions remain hosted gates (docs/audit/gateway-0.9.11-delta.md).
# v0.9.12 to v0.9.14 leave src/config/types.rs, env_config.rs and conf_file.rs byte-identical and
# change no plugin key set (plugins only declare the request headers they change, and OIDC
# refuses two more published session keys); see docs/audit/gateway-0.9.14-delta.md.
# v0.9.15 adds no field to these structs (src/config/types.rs gains helper methods only; env_config.rs
# gains FERRUM_PER_IP_IPV6_PREFIX, FERRUM_HTTP3_CONNECT_UDP_MAX_SESSIONS_PER_IP,
# FERRUM_HTTP3_MAX_UNVALIDATED_HANDSHAKES and FERRUM_MESH_TENANT_TLS_FILE_ROOTS). It removes ldap_auth
# consumer_mapping (now refused), adds rate_limiting ipv6_prefix and mcp_gateway
# sessions.max_sessions_per_principal (older releases reject both, so profiles have not used them), and
# confines plugin environment references to FERRUM_PLUGIN_SECRET_<NAME>; see
# docs/audit/gateway-0.9.15-delta.md.
# v0.9.20 adds no operator field to these structs (src/config/types.rs gains serde(skip) runtime
# fields only) and refuses none of the keys listed here. #6967 closes nested plugin objects; the
# built-in plugins the lab uses were already closed. New keys (waf on_unlisted_content_type,
# openapi_validator operations.parameters, rate_limiting max_state_entries, access_control external
# identity lists, among others) are rejected by older releases, so profiles do not use them yet.
# openapi_validator must be proxy-scoped (src/config/types.rs:6058, #6837), and a refused
# stdout_logging config now fails startup (#6863); the lab's profiles satisfy both. See
# docs/audit/gateway-0.9.20-delta.md.
#
# v0.9.21 (#7114, #7136, #7152, #7218) refuses keys v0.9.20 still accepted: hmac_auth
# allow_unsafe_replayable_v1 (and signing_profile ferrum-hmac-v1), ip_restriction mode, jwks_auth
# providers[].audience, response_caching cache_key_include_query / cache_key_include_consumer,
# mcp_gateway discovery.hide_denied_items, tcp_connection_throttle cleanup_interval_seconds and the
# proxy field pool_max_requests_per_connection, among others. None of them is in the lists below.
# The mcp profile no longer sets discovery.hide_denied_items (policy.hide_denied_tools alone decides
# at v0.9.21). v0.9.21 also requires `scope` on every native PeerAuthentication (#7243); the mesh
# JSON documents (not linted here) carry it. See docs/audit/gateway-0.9.21-delta.md.
#
# Edge v1.0.0 / v1.0.1 removes the passive health-check keys gateway_error_codes and
# split_external_local_origin_errors and refuses unknown keys in every nested proxy and upstream
# object. They are left out of PASSIVE so profiles keep loading on v1.0.1 and v1.1.0 (v1.2.0 and
# later have split_external_local_origin_errors); no profile sets them.
#
# Usage: ruby lab/gateway/lint-profiles.rb [profile.yaml ...]   (default: all *.yaml here)
# Exit status 1 on any finding. `{{TOKEN}}` placeholders are tolerated.

require 'yaml'

# The release the lab runs against, selected as lab/scripts/fetch-gateway.sh does:
# $ANVIL_LAB_RELEASE, else the default pin in RELEASE.lock.
def lab_release
  r = ENV['ANVIL_LAB_RELEASE'].to_s.strip
  r = File.read(File.join(__dir__, 'RELEASE.lock'))[/^release (\S+)$/, 1].to_s if r.empty?
  r.start_with?('v') ? r : "v#{r}"
end
LAB_RELEASE = lab_release.freeze

GATEWAY = %w[version resource_counts proxies consumers plugin_configs upstreams loaded_at known_namespaces
             frontend_tls_cert_path frontend_tls_key_path frontend_tls_source_namespace
             frontend_tls_certificate_sources trust_bundles mesh http_tls_listen_ports].freeze
PROXY = %w[labels id name namespace hosts listen_path backend_scheme backend_host backend_port backend_path
           strip_listen_path preserve_host_header backend_connect_timeout_ms backend_read_timeout_ms
           backend_write_timeout_ms backend_tls_client_cert_path backend_tls_client_key_path
           backend_tls_verify_server_cert backend_tls_server_ca_cert_path dns_override dns_cache_ttl_seconds
           auth_mode plugins pool_idle_timeout_seconds pool_enable_http_keep_alive pool_enable_http2
           pool_tcp_keepalive_seconds pool_http2_keep_alive_interval_seconds pool_http2_keep_alive_timeout_seconds
           pool_http2_initial_stream_window_size pool_http2_initial_connection_window_size
           pool_http2_adaptive_window pool_http2_max_frame_size pool_http2_max_concurrent_streams
           pool_http3_connections_per_backend upstream_id upstream_subset
           api_spec_id circuit_breaker retry response_body_mode listen_port frontend_tls passthrough
           udp_idle_timeout_seconds udp_max_response_amplification_factor tcp_idle_timeout_seconds
           stream_proxy_protocol backend_proxy_protocol stream_match websocket_idle_timeout_seconds
           allowed_methods allowed_ws_origins created_at updated_at].freeze
CONSUMER = %w[labels id username namespace custom_id credentials acl_groups created_at updated_at].freeze
PLUGIN_CONFIG = %w[labels id plugin_name namespace config scope proxy_id enabled priority_override trigger
                   api_spec_id created_at updated_at].freeze
UPSTREAM = %w[labels id name namespace targets algorithm hash_on hash_on_cookie_config health_checks
              service_discovery subsets port_overrides source_locality source_labels locality_lb_strict
              locality_lb_setting backend_tls_client_cert_path backend_tls_client_key_path
              backend_tls_verify_server_cert backend_tls_server_ca_cert_path backend_tls_sni
              backend_tls_san_allow_list api_spec_id created_at updated_at].freeze
TARGET = %w[host port weight tags locality path].freeze
HEALTH = %w[active passive].freeze
ACTIVE = %w[http_path interval_seconds timeout_ms healthy_threshold unhealthy_threshold healthy_status_codes
            use_tls probe_type udp_probe_payload grpc_service_name].freeze
PASSIVE = %w[unhealthy_status_codes unhealthy_threshold unhealthy_window_seconds healthy_after_seconds
             max_ejection_percent consecutive_error_mode consecutive_5xx_ejection_disabled].freeze
BREAKER = %w[failure_threshold success_threshold timeout_seconds cooldown_seconds failure_status_codes
             half_open_max_requests trip_on_connection_errors].freeze
RETRY = %w[max_retries retryable_status_codes retryable_methods backoff retry_on_connect_failure].freeze
SCHEMES = %w[http https tcp tcps udp dtls].freeze
ALGORITHMS = %w[round_robin weighted_round_robin least_connections least_latency consistent_hashing random
                passthrough].freeze
CREDENTIAL_TYPES = { 'keyauth' => %w[key], 'basicauth' => %w[password_hash], 'jwt' => %w[secret],
                     'hmac_auth' => %w[secret], 'mtls_auth' => %w[identity] }.freeze

# Plugin config key sets (closed sets from each plugin's source @ v0.9.5).
REDIS = %w[sync_mode redis_url redis_tls redis_key_prefix redis_pool_size redis_connect_timeout_seconds
           redis_health_check_interval_seconds redis_username redis_password].freeze
PLUGIN_KEYS = {
  'stdout_logging' => %w[filter schema schema_ref],                                   # stdout_logging.rs:64-66
  'key_auth' => %w[key_location hide_credentials],                                    # key_auth.rs:55-66
  'basic_auth' => %w[hide_credentials],                                               # basic_auth.rs:72-93
  'jwt_auth' => %w[token_lookup consumer_claim_field require_exp require_nbf expected_issuer
                   expected_issuers audiences leeway_secs hide_credentials],                           # jwt_auth.rs:170-187
  'hmac_auth' => %w[clock_skew_seconds signing_profile replay_scope
                    replay_max_entries] + REDIS,                                      # hmac_auth.rs:177-183 (allow_unsafe_replayable_v1 removed after v0.9.20)
  'jwks_auth' => %w[providers scope_claim role_claim consumer_identity_claim consumer_header_claim
                    claim_headers claim_headers_separator emit_mesh_request_principal_metadata require_exp
                    jwks_refresh_interval_secs jwks_max_stale_seconds
                    kid_miss_refresh_cooldown_seconds] + REDIS,                       # jwks_auth.rs:256-280
  'access_control' => %w[allowed_consumers disallowed_consumers allowed_groups disallowed_groups
                         allow_authenticated_identity],                               # access_control.rs:293-307
  'request_size_limiting' => %w[max_bytes],                                           # request_size_limiting.rs:34
  'response_size_limiting' => %w[max_bytes require_buffered_check],                   # response_size_limiting.rs:45
  'response_transformer' => %w[rules apply_route_overrides runtime_overlay_scope default_enabled],
  # v0.9.21 keys (OpenAPI RequestTransformerConfig, BodyValidatorConfig, AiPromptShieldConfig,
  # RequestDeduplicationConfig), used by the EXT-E21-* routes.
  'request_transformer' => %w[rules apply_route_overrides runtime_overlay_scope default_enabled],
  'body_validator' => %w[json_schema json_schema_draft required_fields validate_xml required_xml_elements
                         xml_max_entities xml_reject_nested_entities content_types response_json_schema
                         response_required_fields response_validate_xml response_required_xml_elements
                         response_content_types response_status_codes enforcement_mode
                         reject_unsupported_media_types protobuf_descriptor_path protobuf_request_type
                         protobuf_response_type protobuf_method_messages protobuf_reject_unknown_fields
                         grpc_max_decompressed_size_bytes],
  'ai_prompt_shield' => %w[action patterns custom_patterns scan_fields exclude_roles redaction_placeholder
                           max_scan_bytes],
  'request_deduplication' => %w[header_name ttl_seconds inflight_ttl_seconds max_entries max_inflight_entries
                                max_entry_size_bytes max_total_size_bytes applicable_methods scope_by_consumer
                                anonymous_caller_scope caller_partition enforce_required sync_mode redis_url
                                redis_tls redis_key_prefix redis_pool_size redis_connect_timeout_seconds
                                redis_health_check_interval_seconds redis_username redis_password
                                on_redis_unavailable],
  'adaptive_concurrency' => %w[key_by max_tracked_keys min_limit initial_limit max_limit min_samples
                               target_latency_multiplier decrease_ratio increase_step shadow_mode
                               expose_headers],                                       # adaptive_concurrency.rs:141-153
  'ip_restriction' => %w[allow deny],                                                 # ip_restriction.rs:23 (mode removed after v0.9.20)
  'opa' => %w[opa_host policy_path headers timeout_ms max_response_bytes fail_open fail_closed deny_status
              deny_body deny_headers fail_closed_status fail_closed_body fail_closed_headers
              decision_pointer include_method include_path include_query include_query_credentials
              include_headers include_body max_body_bytes include_consumer include_client_ip
              include_service query_ambiguity_policy redact_headers redact_query_keys
              decision_request_headers],                                              # opa.rs:40-67 (prefix)
  'waf' => %w[mode default_rule_action paranoia_level request_inspection request_body_inspection
              response_inspection response_body_inspection log_to_metadata log_to_stdout scan_budget_ms
              max_scan_bytes on_scan_timeout on_body_too_large include_default_rules disabled_default_rules
              rule_modes rule_overrides custom_rules scoring global_exemptions body_methods
              body_content_types inspect_multipart inspect_binary_body disallowed_methods
              reject_status_code reject_content_type reject_body stream],             # waf/mod.rs:62-92
  'openapi_validator' => %w[enforcement_mode validate_request validate_response fail_on_unknown_operation
                            fail_on_missing_response_schema max_body_bytes request_content_types
                            response_content_types schema_draft operations bypass error_response
                            error_truncate_chars],                                    # openapi_validator.rs:144-158
  'ai_request_guard' => %w[max_tokens_limit enforce_max_tokens default_max_tokens supported_schema
                           strict_schema allowed_models blocked_models require_model_for_model_policy
                           require_user_field max_messages max_prompt_characters temperature_range
                           block_system_prompts system_prompt_aliases required_metadata_fields
                           fail_on_uninspectable_body],                               # ai_request_guard.rs:94-110 (prefix)
  'ai_rate_limiter' => %w[token_limit window_seconds count_mode limit_by expose_headers provider
                          on_unmetered_response redis_failure_policy] + REDIS,         # ai_rate_limiter.rs:351-370
  # Added for the policy profile; accepted by `ferrum-edge validate` v0.9.5 and v0.9.7 (live-checked);
  # the key sets of every plugin listed here are unchanged at v0.9.8 and unchanged or only extended
  # at v0.9.9 (source-checked: rate_limiting gains mcp_tool_calls, waf gains on_unlisted_content_type,
  # category_modes and detection_paranoia_level; nothing is removed); unchanged at v0.9.10/v0.9.11/v0.9.14;
  # v0.9.15 adds rate_limiting ipv6_prefix, not listed here yet (older releases rejected it).
  'bot_detection' => %w[blocked_patterns allow_list allow_missing_user_agent custom_response_code],
  'rate_limiting' => %w[limit_by expose_headers limits redis_failure_policy] + REDIS,
  'ai_response_guard' => %w[action pii_patterns custom_pii_patterns blocked_phrases blocked_patterns
                            scan_fields redaction_placeholder max_scan_bytes require_json
                            required_fields max_completion_length grpc],
  'oauth2_introspection' => %w[providers scope_claim role_claim consumer_identity_claim
                               consumer_header_claim allow_provider_fanout],          # oauth2_introspection.rs:231-241 (reject_unknown_keys)
  'ldap_auth' => %w[ldap_url bind_dn_template search_base_dn search_filter canonical_identity_attribute
                    service_account_dn service_account_password group_base_dn group_filter required_groups
                    group_attribute starttls connect_timeout_seconds request_timeout_seconds
                    max_concurrent_requests cache_ttl_seconds max_cache_entries
                    hide_credentials allow_plaintext],                                # ldap_auth.rs:250-490 (keys read; consumer_mapping refused from v0.9.15)
  'mtls_auth' => %w[cert_field allowed_issuers allowed_ca_fingerprints_sha256],         # mtls_auth.rs:995-1045 (keys read)
  'grpc_web' => %w[expose_headers],                                                     # grpc_web.rs:1218 parse_expose_headers (only key; v0.9.7 to v0.9.20)
  'oidc_relying_party' => %w[providers session behavior],                               # oidc_relying_party.rs:89 (CONFIG_FIELDS)
  'soap_ws_security' => %w[reject_missing_security_header content_type timestamp username_token
                           x509_signature saml nonce] + REDIS,                        # soap_ws_security.rs:648-664 (ROOT_CONFIG_KEYS)
  # Added for the mcp profile; the closed key sets (MCP_*_KEYS, reject_unknown_mcp_keys) are
  # identical at v0.9.5, v0.9.7 and v0.9.8 (source-checked); v0.9.9 only adds keys (policy.tools.*
  # allowed_groups / denied_groups, servers.*.openapi); unchanged at v0.9.10/v0.9.11/v0.9.14/v0.9.15
  # (v0.9.15 adds only the nested sessions.max_sessions_per_principal).
  'mcp_gateway' => %w[capabilities discovery enabled endpoint mode observability policy servers
                      sessions validation]                                            # mcp_gateway.rs:99-110 (MCP_CONFIG_KEYS)
}.freeze
NESTED = {
  %w[response_transformer rules] => %w[operation target key value new_key],           # response_transformer.rs:156
  %w[request_transformer rules] => %w[operation target key value new_key],
  %w[waf custom_rules] => %w[id name category severity target match_kind pattern action fp_filters
                             paranoia_min score conditions],                          # waf/rules.rs:11-24
  %w[jwks_auth providers] => %w[jwks_uri discovery_url jwks issuer audiences from_headers
                                from_params forward_original_token require_exp required_scopes
                                required_roles scope_claim role_claim consumer_identity_claim
                                consumer_header_claim claim_headers claim_headers_separator
                                output_claim_headers require_mtls_binding require_dpop dpop_clock_skew_secs
                                dpop_replay_scope dpop_replay_max_entries jwks_max_stale_seconds], # jwks_auth.rs:282-308
  %w[oauth2_introspection providers] => %w[introspection_endpoint discovery_url issuer audiences client_auth
                                           from_headers from_params forward_original_token
                                           positive_cache_ttl_secs negative_cache_ttl_secs request_timeout_ms
                                           max_cache_entries max_cache_entry_bytes max_cache_total_bytes
                                           token_hint_param required_scopes required_roles scope_claim role_claim
                                           consumer_identity_claim consumer_header_claim claim_headers], # oauth2_introspection.rs:282-305
  %w[mtls_auth allowed_issuers] => %w[cn o ou ca_certificate_pem],                    # mtls_auth.rs:217-223
  %w[oidc_relying_party providers] => %w[issuer discovery_url authorization_endpoint token_endpoint
                                        userinfo_endpoint jwks_uri end_session_endpoint client_id client_auth
                                        redirect_uri callback_path logout_path post_logout_redirect_uri scopes
                                        audiences required_scopes required_roles scope_claim role_claim
                                        consumer_identity_claim consumer_header_claim claim_headers
                                        id_token_clock_skew_secs],                    # oidc_relying_party.rs:90 (PROVIDER_FIELDS)
  %w[oidc_relying_party session] => %w[encryption_secret encryption_secret_previous cookie_name store ttl_secs
                                      idle_ttl_secs max_cookie_bytes secure http_only same_site domain path
                                      hide_session_cookie],                           # oidc_relying_party.rs:122 (SESSION_FIELDS)
  %w[oidc_relying_party behavior] => %w[state_ttl_secs state_cache_max_entries state_cache_max_entries_per_source
                                       post_login_redirect_param trusted_redirect_hosts refresh_skew_secs
                                       challenge_html_status challenge_api_status html_accept_substrings
                                       rp_initiated_logout post_login_default_path],  # oidc_relying_party.rs:137 (BEHAVIOR_FIELDS)
  %w[soap_ws_security timestamp] => %w[require max_age_seconds require_expires clock_skew_seconds], # soap_ws_security.rs:670
  %w[soap_ws_security username_token] => %w[enabled password_type credentials created_max_age_seconds
                                           created_clock_skew_seconds created_max_timestamp_divergence_seconds
                                           require_timestamp_binding remove_credential], # soap_ws_security.rs:676
  %w[soap_ws_security content_type] => %w[mode allow_mtom],                          # soap_ws_security.rs:687
  %w[soap_ws_security x509_signature] => %w[enabled trusted_certs allowed_algorithms allowed_digest_algorithms
                                           require_signed_timestamp],               # soap_ws_security.rs:688
  %w[soap_ws_security saml] => %w[enabled trusted_issuers trusted_signing_certs allowed_signature_algorithms
                                 allowed_digest_algorithms audience recipient max_assertion_lifetime_seconds
                                 allowed_subject_confirmation_methods clock_skew_seconds], # soap_ws_security.rs:695
  %w[soap_ws_security nonce] => %w[replay_scope max_cache_size max_encoded_length max_total_cache_bytes], # soap_ws_security.rs:710
  %w[openapi_validator operations] => %w[method path_template path_regex operation_label request_required
                                         request_body responses],                     # openapi_validator.rs:159-167
  # mcp_gateway.rs:111-170 (MCP_ENDPOINT_KEYS ... MCP_OBSERVABILITY_KEYS); `servers` is keyed by server id.
  %w[mcp_gateway endpoint] => %w[path protocol_versions],
  %w[mcp_gateway discovery] => %w[aggregate_prompts aggregate_resources aggregate_tools cache_ttl_seconds
                                  namespace_separator on_new_tool on_schema_change],
  %w[mcp_gateway sessions] => %w[downstream_session_header initialize_upstreams max_sessions session_ttl_seconds
                                 sse_keepalive_seconds sse_listener_max_lifetime_seconds sse_max_event_bytes
                                 sse_max_last_event_id_bytes sse_max_replay_events sse_max_retained_bytes
                                 sse_max_retained_events sse_max_stream_id_bytes sse_max_streams_per_session
                                 sse_multiplexing upstream_session_header],
  %w[mcp_gateway capabilities] => %w[advertise_completions advertise_logging advertise_prompts advertise_resources
                                     advertise_tasks advertise_tools passthrough_unknown_methods],
  %w[mcp_gateway policy] => %w[default_action hide_denied_tools tools],
  %w[mcp_gateway validation] => %w[max_batch_bytes max_batch_item_bytes max_batch_items max_batch_response_bytes
                                   max_catalog_bytes_per_list max_catalog_items_per_list max_upstream_response_bytes
                                   validate_tool_arguments validate_tool_results],
  %w[mcp_gateway observability] => %w[emit_metadata log_argument_hash log_raw_arguments]
}.freeze

$errors = []
def err(file, msg)
  $errors << "#{file}: #{msg}"
end

def count_by(list)
  list.each_with_object(Hash.new(0)) { |x, h| h[x] += 1 }
end

def check_keys(file, where, hash, allowed)
  return err(file, "#{where}: expected a mapping, got #{hash.class}") unless hash.is_a?(Hash)

  (hash.keys - allowed).each { |k| err(file, "#{where}: unknown key '#{k}'") }
end

def lint(file, text = File.read(file))
  doc = YAML.safe_load(text, aliases: false)
  return err(file, 'not a mapping') unless doc.is_a?(Hash)

  check_keys(file, 'top-level', doc, GATEWAY)
  %w[version proxies plugin_configs].each { |k| err(file, "missing required top-level '#{k}'") unless doc.key?(k) }
  proxies = doc['proxies'] || []
  plugins = doc['plugin_configs'] || []
  consumers = doc['consumers'] || []
  upstreams = doc['upstreams'] || []

  if (rc = doc['resource_counts'])
    { 'proxies' => proxies, 'consumers' => consumers, 'plugin_configs' => plugins, 'upstreams' => upstreams }.each do |k, v|
      err(file, "resource_counts.#{k}=#{rc[k]} but found #{v.size}") if rc.key?(k) && rc[k] != v.size
    end
  end

  count_by(proxies.map { |p| p['id'] }).each { |id, n| err(file, "duplicate proxy id #{id}") if n > 1 }
  count_by(plugins.map { |p| p['id'] }).each { |id, n| err(file, "duplicate plugin_config id #{id}") if n > 1 }
  count_by(proxies.map { |p| p['listen_path'] }.compact).each { |lp, n| err(file, "duplicate listen_path #{lp}") if n > 1 }
  count_by(proxies.map { |p| p['listen_port'] }.compact).each { |lp, n| err(file, "duplicate listen_port #{lp}") if n > 1 }

  by_plugin_id = plugins.to_h { |p| [p['id'], p] }
  upstream_ids = upstreams.map { |u| u['id'] }

  proxies.each do |p|
    w = "proxy #{p['id']}"
    check_keys(file, w, p, PROXY)
    scheme = p['backend_scheme']
    err(file, "#{w}: backend_scheme '#{scheme}' invalid") if scheme && !SCHEMES.include?(scheme)
    stream = p.key?('listen_port') && %w[tcp tcps udp dtls].include?(scheme)
    if p.key?('listen_port') && scheme.nil?
      err(file, "#{w}: listen_port set but backend_scheme missing")
    end
    if stream
      err(file, "#{w}: stream proxy must not set listen_path") if p.key?('listen_path')
    else
      err(file, "#{w}: HTTP proxy needs listen_path or hosts") unless p.key?('listen_path') || p.key?('hosts')
      err(file, "#{w}: omit backend_scheme defaults to https - set it explicitly") if scheme.nil?
    end
    if %w[http tcp udp].include?(scheme)
      %w[backend_tls_client_cert_path backend_tls_client_key_path backend_tls_verify_server_cert
         backend_tls_server_ca_cert_path].each do |k|
        err(file, "#{w}: #{k} is rejected for backend_scheme #{scheme}") if p.key?(k)
      end
    end
    if p['upstream_id']
      err(file, "#{w}: upstream_id '#{p['upstream_id']}' not defined") unless upstream_ids.include?(p['upstream_id'])
    else
      err(file, "#{w}: backend_host/backend_port required without upstream_id") unless p['backend_host'] && p['backend_port']
    end
    check_keys(file, "#{w}.circuit_breaker", p['circuit_breaker'], BREAKER) if p.key?('circuit_breaker')
    check_keys(file, "#{w}.retry", p['retry'], RETRY) if p.key?('retry')
    (p['plugins'] || []).each do |a|
      check_keys(file, "#{w}.plugins[]", a, %w[plugin_config_id])
      pc = by_plugin_id[a['plugin_config_id']]
      if pc.nil?
        err(file, "#{w}: references missing plugin_config #{a['plugin_config_id']}")
      elsif pc['scope'] == 'global'
        err(file, "#{w}: references global plugin #{pc['id']}")
      elsif pc['scope'] == 'proxy' && pc['proxy_id'] != p['id']
        err(file, "#{w}: references plugin #{pc['id']} targeted at #{pc['proxy_id']}")
      end
    end
  end

  plugins.each do |pc|
    w = "plugin_config #{pc['id']}"
    check_keys(file, w, pc, PLUGIN_CONFIG)
    err(file, "#{w}: config must be a mapping (null config fails most plugins)") unless pc['config'].is_a?(Hash)
    case pc['scope']
    when 'global' then err(file, "#{w}: global scope must not set proxy_id") if pc.key?('proxy_id')
    when 'proxy'
      owner = proxies.find { |p| p['id'] == pc['proxy_id'] }
      if owner.nil?
        err(file, "#{w}: proxy_id #{pc['proxy_id']} not found")
      elsif (owner['plugins'] || []).none? { |a| a['plugin_config_id'] == pc['id'] }
        err(file, "#{w}: proxy #{owner['id']} does not list it under plugins (it would never run)")
      end
    when 'proxy_group' then err(file, "#{w}: proxy_group must not set proxy_id") if pc.key?('proxy_id')
    else err(file, "#{w}: invalid scope #{pc['scope'].inspect}")
    end
    allowed = PLUGIN_KEYS[pc['plugin_name']]
    if allowed.nil?
      err(file, "#{w}: plugin '#{pc['plugin_name']}' has no key list in this lint (add one from source)")
    elsif pc['config'].is_a?(Hash)
      check_keys(file, "#{w}.config", pc['config'], allowed)
      NESTED.each do |(plugin, field), keys|
        next unless plugin == pc['plugin_name']

        v = pc['config'][field]
        if v.is_a?(Array)
          v.each_with_index { |item, i| check_keys(file, "#{w}.config.#{field}[#{i}]", item, keys) }
        elsif v.is_a?(Hash)
          check_keys(file, "#{w}.config.#{field}", v, keys)
        end
      end
    end
  end

  consumers.each do |c|
    w = "consumer #{c['id']}"
    check_keys(file, w, c, CONSUMER)
    (c['credentials'] || {}).each do |type, entries|
      allowed = CREDENTIAL_TYPES[type]
      next err(file, "#{w}: unknown credential type #{type}") if allowed.nil?
      next err(file, "#{w}: credentials.#{type} must be an array of objects") unless entries.is_a?(Array)

      entries.each { |e| check_keys(file, "#{w}.credentials.#{type}[]", e, allowed) }
    end
  end

  upstreams.each do |u|
    w = "upstream #{u['id']}"
    check_keys(file, w, u, UPSTREAM)
    err(file, "#{w}: port_overrides cannot be set in file mode (types.rs:9548)") if u.key?('port_overrides')
    err(file, "#{w}: unknown algorithm #{u['algorithm']}") if u['algorithm'] && !ALGORITHMS.include?(u['algorithm'])
    (u['targets'] || []).each_with_index { |t, i| check_keys(file, "#{w}.targets[#{i}]", t, TARGET) }
    next unless (hc = u['health_checks'])

    check_keys(file, "#{w}.health_checks", hc, HEALTH)
    check_keys(file, "#{w}.health_checks.active", hc['active'], ACTIVE) if hc['active']
    check_keys(file, "#{w}.health_checks.passive", hc['passive'], PASSIVE) if hc['passive']
  end
rescue Psych::Exception => e
  err(file, "YAML error: #{e.message}")
end

# Self-check, every run: retired pre-1.0 keys and the passive health-check keys removed in Edge
# 1.0.0 / 1.0.1 are reported.
RETIRED = <<~YAML
  version: "1"
  proxies:
    - { id: p, listen_path: /p, backend_scheme: http, backend_host: 127.0.0.1, backend_port: 1,
        pool_max_requests_per_connection: 1,
        plugins: [{ plugin_config_id: h }, { plugin_config_id: i }, { plugin_config_id: j }, { plugin_config_id: m }] }
  plugin_configs:
    - { id: h, plugin_name: hmac_auth, scope: proxy, proxy_id: p, config: { allow_unsafe_replayable_v1: true } }
    - { id: i, plugin_name: ip_restriction, scope: proxy, proxy_id: p, config: { mode: allow_first } }
    - { id: j, plugin_name: jwks_auth, scope: proxy, proxy_id: p, config: { providers: [{ audience: a }] } }
    - { id: m, plugin_name: mcp_gateway, scope: proxy, proxy_id: p, config: { discovery: { hide_denied_items: false } } }
  upstreams:
    - { id: u, targets: [{ host: 127.0.0.1, port: 1 }],
        health_checks: { passive: { gateway_error_codes: [502], split_external_local_origin_errors: true } } }
YAML
lint('self-check', RETIRED)
expected = ["unknown key 'allow_unsafe_replayable_v1'", "unknown key 'mode'", "unknown key 'audience'",
            "unknown key 'hide_denied_items'", "unknown key 'pool_max_requests_per_connection'",
            "unknown key 'gateway_error_codes'", "unknown key 'split_external_local_origin_errors'"]
missed = expected.reject { |e| $errors.any? { |x| x.include?(e) } }
extra = $errors.reject { |x| expected.any? { |e| x.include?(e) } }
abort("self-check: retired keys not reported: #{missed.join(', ')}") unless missed.empty?
abort("self-check: unexpected findings: #{extra.join('; ')}") unless extra.empty?
$errors.clear

files = ARGV.empty? ? Dir[File.join(__dir__, '*.yaml')].sort : ARGV
files.each { |f| lint(f) }
if $errors.empty?
  puts "OK: #{files.size} profile(s) passed structural lint"
else
  puts $errors
  exit 1
end
