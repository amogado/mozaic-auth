//! Client du vault local : spawn `mozaic-vault mcp` en stdio, appels
//! vault.get / vault.set / vault.delete / vault.list. Les valeurs de secrets
//! ne vivent que dans ce process (et le trousseau) — jamais loguées.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};

pub struct Vault {
    child: Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    prochain_id: u64,
}

impl Vault {
    pub fn lancer() -> Result<Self, String> {
        let binaire =
            std::env::var("MOZAIC_VAULT_BIN").unwrap_or_else(|_| "mozaic-vault".to_string());
        let mut child = Command::new(&binaire)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("mozaic-vault introuvable ({binaire}): {e}"))?;
        let stdin = child.stdin.take().ok_or("stdin vault indisponible")?;
        let stdout = child.stdout.take().ok_or("stdout vault indisponible")?;
        let mut v = Vault {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            prochain_id: 1,
        };
        v.appeler(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "mozaic-auth", "version": env!("CARGO_PKG_VERSION")}
            }),
        )?;
        let req = json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}});
        writeln!(v.stdin, "{req}").map_err(|e| format!("vault stdin: {e}"))?;
        v.stdin.flush().map_err(|e| format!("vault flush: {e}"))?;
        Ok(v)
    }

    fn appeler(&mut self, methode: &str, params: Value) -> Result<Value, String> {
        let id = self.prochain_id;
        self.prochain_id += 1;
        let req = json!({"jsonrpc": "2.0", "id": id, "method": methode, "params": params});
        writeln!(self.stdin, "{req}").map_err(|e| format!("vault stdin: {e}"))?;
        self.stdin
            .flush()
            .map_err(|e| format!("vault flush: {e}"))?;
        let mut ligne = String::new();
        loop {
            ligne.clear();
            let n = self
                .stdout
                .read_line(&mut ligne)
                .map_err(|e| format!("vault stdout: {e}"))?;
            if n == 0 {
                return Err("vault a fermé stdout".into());
            }
            let msg: Value = serde_json::from_str(ligne.trim())
                .map_err(|e| format!("vault réponse invalide: {e}"))?;
            if msg.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = msg.get("error") {
                    return Err(format!("vault {methode}: {err}"));
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
        }
    }

    fn appeler_tool(&mut self, outil: &str, args: Value) -> Result<Value, String> {
        let res = self.appeler("tools/call", json!({"name": outil, "arguments": args}))?;
        let is_err = res.get("isError").and_then(Value::as_bool).unwrap_or(false);
        let texte = res
            .get("content")
            .and_then(Value::as_array)
            .and_then(|c| c.first())
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if is_err {
            return Err(texte);
        }
        Ok(res)
    }

    /// Lit un secret. Err si absent.
    pub fn get(&mut self, nom: &str) -> Result<String, String> {
        let res = self.appeler_tool("vault.get", json!({"nom": nom}))?;
        let texte = res
            .get("content")
            .and_then(Value::as_array)
            .and_then(|c| c.first())
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str)
            .ok_or("vault.get: réponse sans texte")?;
        let v: Value = serde_json::from_str(texte).map_err(|_| texte.to_string())?;
        v.as_str()
            .map(str::to_string)
            .ok_or_else(|| "vault.get: la valeur n'est pas une chaîne".to_string())
    }

    /// Écrit un secret.
    pub fn set(&mut self, nom: &str, valeur: &str, description: &str) -> Result<(), String> {
        self.appeler_tool(
            "vault.set",
            json!({"nom": nom, "valeur": valeur, "description": description}),
        )?;
        Ok(())
    }

    /// Supprime une entrée. Ok même si absente.
    pub fn delete(&mut self, nom: &str) -> Result<(), String> {
        self.appeler_tool("vault.delete", json!({"nom": nom}))?;
        Ok(())
    }

    /// Liste les noms des entrées (jamais les valeurs).
    pub fn list(&mut self) -> Result<Vec<String>, String> {
        let res = self.appeler_tool("vault.list", json!({}))?;
        let texte = res
            .get("content")
            .and_then(Value::as_array)
            .and_then(|c| c.first())
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str)
            .ok_or("vault.list: réponse sans texte")?;
        let v: Value =
            serde_json::from_str(texte).map_err(|_| "vault.list: JSON invalide".to_string())?;
        Ok(v.get("entrees")
            .and_then(Value::as_array)
            .map(|t| {
                t.iter()
                    .filter_map(|e| e.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// true si une entrée existe (sans lire sa valeur).
    pub fn existe(&mut self, nom: &str) -> bool {
        self.list()
            .map(|l| l.iter().any(|n| n == nom))
            .unwrap_or(false)
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
