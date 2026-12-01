// SPDX-License-Identifier: EUPL-1.2

//! Runs the root helpers through pkexec and reports their events to the agent.
//!
//! The subscription first sends [`Update::Ready`] with a sender for [`TunnelCommand`]s.
//! A connect starts `pkexec <helper>` for its profile, writes the request line, and keeps the
//! helper's stdin open; a disconnect closes it, which makes the helper stop openfortivpn.
//! Each profile has its own helper, so tunnels run side by side; every update names its
//! profile.

use cosmic::iced::{
    Subscription,
    futures::{SinkExt, channel::mpsc::Sender},
    stream,
};
use cosmic_applet_fortivpn::{
    HELPER_NAME, LIBEXEC_DIR,
    profile::ProfileId,
    protocol::{Event, Request},
};
use std::{collections::HashMap, process::Stdio};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{ChildStdin, Command},
    sync::{mpsc, oneshot},
};

/// Most of pkexec's stderr kept for an error message.
const MAX_STDERR: u64 = 4096;

/// Requests from the agent to the tunnel task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunnelCommand {
    Connect(Request),
    Disconnect(ProfileId),
}

/// What the tunnel task reports.
#[derive(Clone, Debug)]
pub enum Update {
    /// The task is running and takes commands through this sender.
    Ready(mpsc::UnboundedSender<TunnelCommand>),
    /// An event from a profile's helper.
    Event(ProfileId, Event),
    /// A profile's helper process ended.
    Ended(ProfileId, Ended),
}

/// How the pkexec process ended. Only interesting when the helper reported nothing itself,
/// e.g. because pkexec refused to run it.
#[derive(Clone, Debug)]
pub struct Ended {
    /// Exit code of pkexec: the helper's own, or 126 (dialog dismissed) and 127 (not
    /// authorized, or the helper is missing) from pkexec itself.
    pub code: Option<i32>,
    /// What pkexec or the helper wrote to stderr, for the error message.
    pub stderr: String,
}

pub fn subscription() -> Subscription<Update> {
    Subscription::run(|| stream::channel(32, run))
}

/// What a running helper reports back to the task: it ended.
struct Finished(ProfileId, Ended);

async fn run(mut output: Sender<Update>) {
    let (tx, mut commands) = mpsc::unbounded_channel();
    if output.send(Update::Ready(tx)).await.is_err() {
        return;
    }
    // Dropping a profile's sender closes its helper's stdin.
    let mut running: HashMap<ProfileId, oneshot::Sender<()>> = HashMap::new();
    let (finished_tx, mut finished) = mpsc::unbounded_channel::<Finished>();
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(TunnelCommand::Connect(request)) => {
                    let id = request.profile.clone();
                    if running.contains_key(&id) {
                        tracing::warn!(%id, "a helper already runs for this profile");
                        continue;
                    }
                    let (stop_tx, stop) = oneshot::channel();
                    running.insert(id.clone(), stop_tx);
                    let output = output.clone();
                    let finished_tx = finished_tx.clone();
                    tokio::spawn(async move {
                        let ended = run_helper(&request, stop, output).await;
                        let _ = finished_tx.send(Finished(request.profile, ended));
                    });
                }
                Some(TunnelCommand::Disconnect(id)) => {
                    running.remove(&id);
                }
                // The agent is gone: dropping `running` stops every helper.
                None => return,
            },
            Some(Finished(id, ended)) = finished.recv() => {
                running.remove(&id);
                if output.send(Update::Ended(id, ended)).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Runs one helper process until it exits. `stop` fires, or is dropped, to disconnect.
async fn run_helper(
    request: &Request,
    mut stop: oneshot::Receiver<()>,
    mut output: Sender<Update>,
) -> Ended {
    let helper = format!("{LIBEXEC_DIR}/{HELPER_NAME}");
    let mut child = match Command::new("pkexec")
        .arg(&helper)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            return Ended {
                code: None,
                stderr: format!("pkexec: {err}"),
            };
        }
    };
    tracing::info!(?request, %helper, "started helper");

    let mut stdin = send_request(child.stdin.take(), request).await;
    let stderr = child.stderr.take().map(|stderr| {
        tokio::spawn(async move {
            let mut text = String::new();
            let _ = stderr.take(MAX_STDERR).read_to_string(&mut text).await;
            text
        })
    });

    if let Some(stdout) = child.stdout.take() {
        let mut lines = BufReader::new(stdout).lines();
        let mut stopping = false;
        loop {
            tokio::select! {
                line = lines.next_line() => match line {
                    Ok(Some(line)) => {
                        if let Some(event) = Event::parse(&line)
                            && output
                                .send(Update::Event(request.profile.clone(), event))
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                },
                // Closing stdin tells the helper to disconnect; its output runs on until it
                // has cleaned up.
                _ = &mut stop, if !stopping => {
                    stopping = true;
                    stdin = None;
                }
            }
        }
    }
    drop(stdin);

    let code = child.wait().await.ok().and_then(|status| status.code());
    let stderr = match stderr {
        Some(task) => task.await.unwrap_or_default(),
        None => String::new(),
    };
    Ended { code, stderr }
}

/// Writes the request line and returns the still open stdin.
async fn send_request(stdin: Option<ChildStdin>, request: &Request) -> Option<ChildStdin> {
    let mut stdin = stdin?;
    match stdin.write_all(request.to_line().as_bytes()).await {
        Ok(()) => Some(stdin),
        Err(err) => {
            // The helper exited early; its exit status and output say why.
            tracing::warn!(%err, "could not send the request to the helper");
            None
        }
    }
}
