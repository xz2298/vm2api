//! `POST /vms/:id/reset-fingerprint` (panel-routes.mjs:7945-8059): give the slot a new generated
//! workstation fingerprint (keeping the physical machine id), reseed the 3-OS machine profile for an
//! account slot, rewrite the live credential's public machine profile through vm2-oauth's single
//! writer, and republish to the kernel.
//!
//! The fingerprint pack comes from vm2-slot's [`vm2_slot::lifecycle::remove::IdentitySource`]
//! (`assignComputerFingerprint`; its production implementation is S2b's). The record work runs on the
//! slot's queue (Node `withVmLock(vmPath)`); never touches the slot's exit or id.

use super::commit::CommitCtx;
use super::{commit_ctx, err, msg, ok, seg4};
use crate::handlers::RequestMeta;
use crate::handlers::slots::js::{path, string_or_empty, trim, truthy};
use crate::state::PanelState;
use axum::Extension;
use axum::extract::State;
use axum::response::Response;
use serde_json::{Value, json};
use vm2_oauth::credfile::{MachineProfileSource, to_public_slot_machine_profile};
use vm2_slot::identity::computer::{ComputerEnv, KinComputer};
use vm2_slot::identity::native::{CreateIdentityArgs, create_unified_computer_identity};
use vm2_slot::identity::unified::{read_computer_profile, sanitize_computer_profile_for_api};
use vm2_slot::env::SlotEnv;
use vm2_slot::jscompat_local::json::JsValue;
use vm2_slot::json_bridge::{from_serde, to_serde};
use vm2_slot::machine_spec::SystemRandom;

pub fn codex_computer_dir(project_root: &str, vm_id: &str) -> String {
    format!("{}/data/computers/{}", project_root.trim_end_matches('/'), vm_id.trim())
}

pub fn read_codex_computer_profile(project_root: &str, vm_id: &str) -> Option<Value> {
    let dir = codex_computer_dir(project_root, vm_id);
    let raw = read_computer_profile(&dir)?;
    let sanitized = sanitize_computer_profile_for_api(&JsValue::Object(raw))?;
    Some(to_serde(&JsValue::Object(sanitized)))
}

fn opt_str(v: Option<&Value>) -> Option<String> {
    v.filter(|x| truthy(Some(x)))
        .map(|x| string_or_empty(Some(x)))
}

fn bump(v: Option<&Value>) -> f64 {
    let n = crate::handlers::slots::js::number(v);
    (if n.is_finite() && n != 0.0 { n } else { 0.0 }) + 1.0
}

/// `POST /api/panel/vms/:id/reset-fingerprint`.
pub async fn reset_fingerprint(
    State(state): State<PanelState>,
    Extension(meta): Extension<RequestMeta>,
) -> Response {
    let cx = match commit_ctx(&state) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let id = seg4(&meta.path);
    if !vm2_slot::vm_file::is_valid_vm_id(&id) {
        return msg(404, "vm not found");
    }
    let (cx2, id2) = (cx.clone(), id.clone());
    match cx
        .lc
        .exec
        .run(&id, move || async move { reset_locked(&cx2, &id2).await })
        .await
    {
        Ok(r) => r,
        Err(e) => super::err(409, "migration_busy", &e.to_string()),
    }
}

async fn reset_locked(cx: &CommitCtx, id: &str) -> Response {
    let rt = &cx.rt;
    let Some(mut vm) = cx.read(id) else {
        return msg(404, "vm not found");
    };
    let prev_machine = trim(&string_or_empty(path(
        Some(&vm),
        &["fingerprint", "guest_machine_id"],
    )))
    .to_owned();
    let prev_obj = match from_serde(&vm) {
        JsValue::Object(o) => o,
        _ => Default::default(),
    };
    // `assignComputerFingerprint` throws when kin-computer fails; the route has no catch, so
    // server.mjs answers its generic 500 and nothing is written (P6-17).
    let generated = match cx.lc.deps.identity.computer_pack(&prev_obj) {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(vm = id, code = %e.code, "reset-fingerprint: computer pack failed: {}", e.message);
            return crate::response::internal_error();
        }
    };
    let physical = {
        let g = generated
            .get("guest_machine_id")
            .filter(|v| v.truthy())
            .map(JsValue::to_js_string)
            .unwrap_or_else(|| prev_machine.clone());
        trim(&g).to_owned()
    };
    let gen_v = to_serde(&JsValue::Object(generated.clone()));
    vm["timezone"] = gen_v.get("timezone").cloned().unwrap_or(Value::Null);
    vm["locale"] = gen_v.get("locale").cloned().unwrap_or(Value::Null);
    if gen_v.get("timezone").is_none() {
        vm.as_object_mut().map(|m| m.shift_remove("timezone"));
    }
    if gen_v.get("locale").is_none() {
        vm.as_object_mut().map(|m| m.shift_remove("locale"));
    }
    let mut fp = to_serde(&JsValue::Object(
        vm2_slot::lifecycle::remove::apply_generated_fingerprint(&Default::default(), &generated),
    ));
    if !physical.is_empty() {
        fp["guest_machine_id"] = json!(physical);
    }
    vm["fingerprint"] = fp;
    // `vm.updated_at = generated.reset_at` (undefined → dropped).
    match gen_v.get("reset_at") {
        Some(v) => vm["updated_at"] = v.clone(),
        None => {
            vm.as_object_mut().map(|m| m.shift_remove("updated_at"));
        }
    }
    let home = cx.home_dir(id);
    let codex = vm2_slot::kind::is_codex_vm(&from_serde(&vm));
    let account = path(Some(&vm), &["claude", "account_uuid"])
        .filter(|v| truthy(Some(v)))
        .is_some()
        || path(Some(&vm), &["claude", "email"])
            .filter(|v| truthy(Some(v)))
            .is_some()
        || truthy(vm.get("machine_profile"));
    if !codex && account {
        vm["slot_epoch"] = json!(bump(vm.get("slot_epoch")));
        vm["profile_generation"] = json!(bump(vm.get("profile_generation")));
        let c = vm.get("claude").cloned();
        let hint = |k: &str| opt_str(path(c.as_ref(), &[k])).or_else(|| opt_str(vm.get(k)));
        let (acct, email, org) = (hint("account_uuid"), hint("email"), hint("org_uuid"));
        let tz = opt_str(vm.get("timezone"));
        let ensured = rt.ensure_machine_profile(
            &mut vm,
            acct.as_deref(),
            email.as_deref(),
            org.as_deref(),
            tz.as_deref(),
            true,
        );
        if ensured.profile.is_some() {
            vm["machine_profile_opt_in"] = json!(true);
        }
        if let Some(n) = ensured
            .profile
            .as_ref()
            .and_then(|p| p.get("reseed_nonce"))
            .filter(|v| truthy(Some(v)))
        {
            vm["profile_reseed_nonce"] = n.clone();
        }
        if !physical.is_empty() && vm.get("fingerprint").is_some_and(Value::is_object) {
            vm["fingerprint"]["guest_machine_id"] = json!(physical);
        }
        rt.sync_claude_profile_json(&vm, false);
        if let (Some(mut live), Some(profile)) = (
            vm2_oauth::credfile::read_worker_credential_file(&home),
            ensured.profile.clone(),
        ) {
            if rt.kernel_supports_machine_profile(&vm, None) {
                live["machineProfile"] = to_public_slot_machine_profile(&profile);
                let _ = cx
                    .write_credential(id, &live, MachineProfileSource::Explicit(profile))
                    .await;
            } else {
                if let Some(m) = live.as_object_mut() {
                    m.shift_remove("machineProfile");
                    m.shift_remove("machine_profile");
                }
                let _ = cx
                    .write_credential(id, &live, MachineProfileSource::Exclude)
                    .await;
            }
        }
        let account_id = opt_str(path(c.as_ref(), &["account_uuid"]))
            .or_else(|| opt_str(vm.get("account_uuid")));
        let epoch = crate::handlers::slots::js::number(vm.get("slot_epoch"));
        rt.reset_session_state(id, account_id.as_deref(), epoch);
    }
    cx.write(id, &vm);
    if !physical.is_empty() {
        rt.write_guest_machine_id(id, &physical);
    }
    rt.apply_official_fingerprint(id);
    if let Some(fresh) = cx.read(id) {
        vm = fresh;
    }
    rt.sync_identity_timezone(&vm, None).await;
    if !codex && !rt.host_native(&vm) {
        let slot_dir = cx.slot_dir(id);
        if slot_dir.join("run").join("kernel.json").exists() {
            rt.write_kernel_config(&vm, true, None);
        }
        let _ = rt.host_sync_credentials(&vm).await;
        rt.host_sync_claude_profile(&vm).await;
        if rt.custom_kvm_slot(&vm) {
            rt.sync_custom_kvm(&vm, &["credentials", "kernel_config", "managed_preset"])
                .await;
        }
        rt.kernel_slot_reset(&vm, None).await;
        rt.restart_kernel(&vm).await;
    }
    ok(json!({ "id": id, "fingerprint": vm.get("fingerprint").cloned().unwrap_or(Value::Null) }))
}

/// `POST /api/panel/vms/:id/fingerprint/reset` (panel-routes.mjs:8185-8265):
/// regenerate the native Linux physical-machine computer profile for a Codex/GPT slot.
pub async fn reset_codex_fingerprint(
    State(state): State<PanelState>,
    Extension(meta): Extension<RequestMeta>,
) -> Response {
    let cx = match commit_ctx(&state) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let id = seg4(&meta.path);
    if !vm2_slot::vm_file::is_valid_vm_id(&id) {
        return msg(404, "vm not found");
    }
    let (cx2, id2) = (cx.clone(), id.clone());
    match cx
        .lc
        .exec
        .run(&id, move || async move { reset_codex_locked(&cx2, &id2).await })
        .await
    {
        Ok(r) => r,
        Err(e) => err(409, "migration_busy", &e.to_string()),
    }
}

async fn reset_codex_locked(cx: &CommitCtx, id: &str) -> Response {
    let Some(mut vm) = cx.read(id) else {
        return err(404, "vm_not_found", "vm not found");
    };
    if !vm2_slot::kind::is_codex_vm(&from_serde(&vm)) {
        return err(
            400,
            "codex_slot_only",
            "仅 OpenAI/Codex 槽位支持重置统一物理机特征",
        );
    }
    let project_root = cx.lc.deps.store.project_root().to_owned();
    let computer_dir = codex_computer_dir(&project_root, id);
    let prev = read_computer_profile(&computer_dir);
    let prev_rev = prev
        .as_ref()
        .and_then(|p| p.get("fingerprint_rev"))
        .and_then(|v| match v {
            JsValue::Number(n) if n.is_finite() && *n >= 1.0 => Some(*n as u64),
            _ => None,
        });
    let next_rev = prev_rev.map(|r| r + 1).unwrap_or(1);
    let ip = opt_str(path(Some(&vm), &["proxy", "geo", "ip"]))
        .or_else(|| opt_str(path(Some(&vm), &["runtime", "ip"])))
        .or_else(|| opt_str(vm.get("ip")));
    let bound_ip = ip.clone().or_else(|| {
        prev.as_ref()
            .and_then(|p| p.get("egress"))
            .and_then(|e| e.get("bound_ip"))
            .and_then(JsValue::as_str)
            .map(str::to_owned)
    });
    let proxy_geo = path(Some(&vm), &["proxy", "geo"])
        .filter(|v| v.is_object())
        .map(from_serde);
    let tz = opt_str(vm.get("timezone"));
    let explicit_geo = tz.as_deref().map(|t| from_serde(&json!({ "timezone": t })));
    let account = prev
        .as_ref()
        .and_then(|p| p.get("account").cloned())
        .or_else(|| {
            Some(from_serde(&json!({
                "email": opt_str(path(Some(&vm), &["codex", "email"])).or_else(|| opt_str(vm.get("email"))),
                "chatgpt_account_id": opt_str(path(Some(&vm), &["codex", "chatgpt_account_id"])),
            })))
        });
    let args = CreateIdentityArgs {
        env_id: id.to_owned(),
        out_dir: computer_dir.clone(),
        provider: Some(JsValue::from("codex")),
        platform: Some(JsValue::from("linux")),
        runtime: Some(JsValue::from("host")),
        bound_ip: bound_ip.clone().map(JsValue::from),
        request_ip: ip.or(bound_ip).map(JsValue::from),
        proxy_geo,
        explicit_geo,
        fingerprint_rev: Some(JsValue::Number(next_rev as f64)),
        account,
        force: Some(JsValue::Bool(true)),
        ..Default::default()
    };
    let now_iso = vm2_slot::util::iso_from_ms(cx.now());
    let created = tokio::task::spawn_blocking(move || {
        let env = SlotEnv::from_process();
        let tool = KinComputer::from_env(&env, &project_root);
        let random = SystemRandom;
        let ce = ComputerEnv {
            tool: &tool,
            random: &random,
            env: &env,
            cpuinfo_path: "/proc/cpuinfo",
        };
        create_unified_computer_identity(&args, &ce, &now_iso)
    })
    .await;
    let identity = match created {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            let code = e.code.as_deref().unwrap_or("fingerprint_reset_failed");
            return err(500, code, &e.message);
        }
        Err(e) => {
            return err(500, "fingerprint_reset_failed", &e.to_string());
        }
    };
    let profile = identity.get("profile").cloned().unwrap_or(JsValue::Null);
    let next_install_id = profile
        .get("device")
        .and_then(|d| d.get("installation_id"))
        .and_then(JsValue::as_str)
        .map(str::to_owned);
    let dev_tz = profile
        .get("device")
        .and_then(|d| d.get("timezone"))
        .and_then(JsValue::as_str)
        .map(str::to_owned);
    let dev_locale = profile
        .get("device")
        .and_then(|d| d.get("locale"))
        .and_then(JsValue::as_str)
        .map(str::to_owned);
    if let Some(inst) = next_install_id {
        vm["device_id"] = json!(inst);
        if !vm.get("codex").is_some_and(Value::is_object) {
            vm["codex"] = json!({});
        }
        if let Some(c) = vm.get_mut("codex").and_then(Value::as_object_mut) {
            c.insert("installation_id".into(), json!(inst));
        }
    }
    if let Some(t) = dev_tz {
        if vm.get("timezone_source").and_then(Value::as_str) != Some("manual") {
            vm["timezone"] = json!(t);
        }
    }
    if let Some(loc) = dev_locale {
        vm["locale"] = json!(loc);
    }
    vm["updated_at"] = json!(vm2_slot::util::iso_from_ms(cx.now()));
    cx.write(id, &vm);
    let sanitized = sanitize_computer_profile_for_api(&profile)
        .map(|o| to_serde(&JsValue::Object(o)))
        .unwrap_or(Value::Null);
    ok(json!({
        "ok": true,
        "id": id,
        "computer_profile": sanitized,
    }))
}
