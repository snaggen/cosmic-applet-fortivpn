// SPDX-License-Identifier: EUPL-1.2

//! The session-bus interface between the agent and the applets.
//!
//! The agent owns the tunnel and serves [`AgentInterface`] under [`NAME`]. Every applet
//! instance (one per panel output) is a client: it reads the state as properties, follows
//! `PropertiesChanged`, and calls `Connect`, `Disconnect`, `SaveProfile` and the like. D-Bus
//! activation starts the agent on first use.

use crate::{
    state::{Conflict, Failure, Status},
    stats::Traffic,
};
use cosmic::iced::{Subscription, futures::SinkExt, stream};
use cosmic_applet_fortivpn::{
    gateway::Gateway,
    profile::{self, LoginMethod, Profile, ProfileId},
};
use std::{collections::HashMap, time::SystemTime};
use tokio::sync::mpsc;
use zbus::{
    fdo::{RequestNameFlags, RequestNameReply},
    object_server::InterfaceRef,
    zvariant::OwnedValue,
};

/// Well-known bus name of the agent.
pub const NAME: &str = "io.github.snaggen.CosmicAppletFortivpn";
/// Object path of the agent.
pub const PATH: &str = "/io/github/snaggen/CosmicAppletFortivpn";
/// Interface name.
pub const INTERFACE: &str = "io.github.snaggen.CosmicAppletFortivpn1";

/// Connection state as published on the bus.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Disconnected,
    Connecting,
    WaitingForLogin,
    Connected,
    Disconnecting,
    CertUntrusted,
    Failed,
    /// The tunnel went down and the agent reconnects by itself.
    Reconnecting,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::WaitingForLogin => "waiting-for-login",
            Self::Connected => "connected",
            Self::Disconnecting => "disconnecting",
            Self::CertUntrusted => "cert-untrusted",
            Self::Failed => "failed",
            Self::Reconnecting => "reconnecting",
        }
    }

    /// Unknown values (from a newer agent) read as `Failed`.
    pub fn parse(s: &str) -> Self {
        match s {
            "disconnected" => Self::Disconnected,
            "connecting" => Self::Connecting,
            "waiting-for-login" => Self::WaitingForLogin,
            "connected" => Self::Connected,
            "disconnecting" => Self::Disconnecting,
            "cert-untrusted" => Self::CertUntrusted,
            "reconnecting" => Self::Reconnecting,
            _ => Self::Failed,
        }
    }
}

/// A profile as the applet shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileInfo {
    pub id: String,
    pub name: String,
    /// `saml` or `password`.
    pub method: String,
    /// `host:port`.
    pub address: String,
    /// SHA-256 digest of the certificate trusted although it does not validate, empty if
    /// none.
    pub trusted_cert: String,
}

/// How a profile travels on the bus: `(id, name, method, address, trusted_cert)`.
type ProfileTuple = (String, String, String, String, String);

impl ProfileInfo {
    fn from_profile(profile: &Profile) -> Self {
        Self {
            id: profile.id.to_string(),
            name: profile.name.clone(),
            method: profile.method.as_str().to_owned(),
            address: profile.gateway.address(),
            trusted_cert: profile
                .gateway
                .trusted_cert
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
        }
    }

    fn to_tuple(&self) -> ProfileTuple {
        (
            self.id.clone(),
            self.name.clone(),
            self.method.clone(),
            self.address.clone(),
            self.trusted_cert.clone(),
        )
    }

    fn from_tuple((id, name, method, address, trusted_cert): ProfileTuple) -> Self {
        Self {
            id,
            name,
            method,
            address,
            trusted_cert,
        }
    }
}

/// The state of one profile's connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// The profile id.
    pub id: String,
    pub state: State,
    /// Unix time the tunnel came up, 0 when not connected.
    pub connected_since: u64,
    /// The tunnel's local IP address, empty when not connected.
    pub address: String,
    /// Traffic through the tunnel, zero when not connected.
    pub traffic: Traffic,
    /// Failure code when `state` is `Failed`: see [`failure_code`].
    pub failure: String,
    pub failure_detail: String,
}

/// How a connection travels on the bus: `(id, state, connected_since, address, received,
/// sent, receive_rate, send_rate, failure, failure_detail)`.
type ConnectionTuple = (
    String,
    String,
    u64,
    String,
    u64,
    u64,
    u64,
    u64,
    String,
    String,
);

impl ConnectionInfo {
    /// A connection in `status`. The `with_*` methods add the rest.
    pub fn new(id: &ProfileId, status: &Status) -> Self {
        let (failure, failure_detail) = match status {
            Status::Failed(failure) => failure_code(failure),
            _ => (String::new(), String::new()),
        };
        Self {
            id: id.to_string(),
            state: match status {
                Status::Disconnected => State::Disconnected,
                Status::Checking | Status::Starting(_) | Status::Connecting => State::Connecting,
                Status::LoggingIn | Status::WaitingForLogin => State::WaitingForLogin,
                Status::Connected { .. } => State::Connected,
                Status::Disconnecting => State::Disconnecting,
                Status::CertUntrusted(_) => State::CertUntrusted,
                Status::Failed(_) => State::Failed,
            },
            connected_since: match status {
                Status::Connected { since } => unix_time(*since),
                _ => 0,
            },
            failure,
            failure_detail,
            ..Self::default()
        }
    }

    /// Adds address and traffic, which are only published while connected.
    pub fn with_tunnel(mut self, address: Option<&str>, traffic: Traffic) -> Self {
        if self.state == State::Connected {
            self.address = address.unwrap_or_default().to_owned();
            self.traffic = traffic;
        }
        self
    }

    /// Shows `Reconnecting` while a reconnect runs and the tunnel is not up.
    pub fn with_reconnect(mut self, reconnecting: bool) -> Self {
        if reconnecting && self.state != State::Connected {
            self.state = State::Reconnecting;
        }
        self
    }

    fn to_tuple(&self) -> ConnectionTuple {
        (
            self.id.clone(),
            self.state.as_str().to_owned(),
            self.connected_since,
            self.address.clone(),
            self.traffic.received,
            self.traffic.sent,
            self.traffic.receive_rate,
            self.traffic.send_rate,
            self.failure.clone(),
            self.failure_detail.clone(),
        )
    }

    fn from_tuple(tuple: ConnectionTuple) -> Self {
        let (id, state, connected_since, address, received, sent, receive_rate, send_rate, f, d) =
            tuple;
        Self {
            id,
            state: State::parse(&state),
            connected_since,
            address,
            traffic: Traffic {
                received,
                sent,
                receive_rate,
                send_rate,
            },
            failure: f,
            failure_detail: d,
        }
    }
}

/// Everything an applet shows, as one value. Published by the agent as properties.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// The state the panel icon shows: connected while any tunnel is up, otherwise the state
    /// of the most recent attempt.
    pub state: State,
    /// The profiles that were connected or tried in this session, most recent first.
    pub connections: Vec<ConnectionInfo>,
    /// The VPN accounts, sorted by name.
    pub profiles: Vec<ProfileInfo>,
    /// Why profiles could not be read, empty if they could.
    pub profiles_error: String,
    /// A configure helper runs (waiting for the admin password).
    pub configuring: bool,
    pub configure_error: String,
    /// The setting: reconnect by itself after the tunnel went down or after sleep.
    pub auto_reconnect: bool,
    /// The setting: several tunnels at once, instead of switching.
    pub allow_concurrent: bool,
}

impl Snapshot {
    /// The connections, most recent first. The `with_*` methods add the rest.
    pub fn new(connections: Vec<ConnectionInfo>) -> Self {
        Self {
            state: aggregate_state(&connections),
            connections,
            ..Self::default()
        }
    }

    /// Adds the profiles, and why some could not be read.
    pub fn with_profiles(mut self, profiles: &[Profile], error: Option<&str>) -> Self {
        self.profiles = profiles.iter().map(ProfileInfo::from_profile).collect();
        self.profiles_error = error.unwrap_or_default().to_owned();
        self
    }

    /// Adds whether the configure helper runs, and its last error.
    pub fn with_configure(mut self, configuring: bool, error: Option<&str>) -> Self {
        self.configuring = configuring;
        self.configure_error = error.unwrap_or_default().to_owned();
        self
    }

    /// Adds the settings.
    pub fn with_settings(mut self, auto_reconnect: bool, allow_concurrent: bool) -> Self {
        self.auto_reconnect = auto_reconnect;
        self.allow_concurrent = allow_concurrent;
        self
    }

    /// The connection of profile `id`, if it was tried in this session.
    pub fn connection(&self, id: &str) -> Option<&ConnectionInfo> {
        self.connections.iter().find(|c| c.id == id)
    }

    /// The name of profile `id`, or the id if it is gone.
    pub fn profile_name(&self, id: &str) -> String {
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .map_or_else(|| id.to_owned(), |p| p.name.clone())
    }

    /// Builds a snapshot from the agent's properties (`GetAll`). Missing or mistyped
    /// properties keep their defaults.
    pub fn from_properties(props: &HashMap<String, OwnedValue>) -> Self {
        let string = |key: &str| {
            props
                .get(key)
                .and_then(|v| String::try_from(v.clone()).ok())
                .unwrap_or_default()
        };
        let flag = |key: &str| {
            props
                .get(key)
                .and_then(|v| bool::try_from(v).ok())
                .unwrap_or_default()
        };
        Self {
            state: State::parse(&string("State")),
            connections: props
                .get("Connections")
                .and_then(|v| Vec::<ConnectionTuple>::try_from(v.clone()).ok())
                .unwrap_or_default()
                .into_iter()
                .map(ConnectionInfo::from_tuple)
                .collect(),
            profiles: props
                .get("Profiles")
                .and_then(|v| Vec::<ProfileTuple>::try_from(v.clone()).ok())
                .unwrap_or_default()
                .into_iter()
                .map(ProfileInfo::from_tuple)
                .collect(),
            profiles_error: string("ProfilesError"),
            configuring: flag("Configuring"),
            configure_error: string("ConfigureError"),
            auto_reconnect: flag("AutoReconnect"),
            allow_concurrent: flag("AllowConcurrent"),
        }
    }
}

/// Connected while any tunnel is up, otherwise the state of the most recent connection that
/// is not disconnected. `connections` are most recent first.
fn aggregate_state(connections: &[ConnectionInfo]) -> State {
    if connections.iter().any(|c| c.state == State::Connected) {
        return State::Connected;
    }
    connections
        .iter()
        .map(|c| c.state)
        .find(|state| *state != State::Disconnected)
        .unwrap_or(State::Disconnected)
}

/// Failure code and detail for the bus; the applet translates the code.
fn failure_code(failure: &Failure) -> (String, String) {
    let (code, detail) = match failure {
        Failure::NotConfigured => ("not-configured", ""),
        Failure::Busy => ("busy", ""),
        Failure::AuthFailed => ("auth-failed", ""),
        Failure::NotAuthorized(why) => ("not-authorized", why.as_str()),
        Failure::Stopped => ("stopped", ""),
        Failure::Lost => ("lost", ""),
        Failure::Unreachable(why) => ("unreachable", why.as_str()),
        Failure::Conflict(Conflict::Dns) => ("conflict-dns", ""),
        Failure::Conflict(Conflict::FullTunnel) => ("conflict-full-tunnel", ""),
        Failure::Other(why) => ("other", why.as_str()),
    };
    (code.to_owned(), detail.to_owned())
}

/// Converts a monotonic instant to Unix time, for showing the uptime in another process.
fn unix_time(instant: std::time::Instant) -> u64 {
    let ago = instant.elapsed();
    SystemTime::now()
        .checked_sub(ago)
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

/// Requests from an applet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentCommand {
    Connect(ProfileId),
    /// Disconnects one profile, or all with `None`.
    Disconnect(Option<ProfileId>),
    SaveProfile {
        id: ProfileId,
        name: String,
        method: LoginMethod,
        address: String,
    },
    RemoveProfile(ProfileId),
    ForgetCert(ProfileId),
    SetAutoReconnect(bool),
    SetAllowConcurrent(bool),
}

fn invalid(err: impl std::fmt::Display) -> zbus::fdo::Error {
    zbus::fdo::Error::InvalidArgs(err.to_string())
}

/// The agent's D-Bus object.
pub struct AgentInterface {
    commands: mpsc::UnboundedSender<AgentCommand>,
    snapshot: Snapshot,
}

#[zbus::interface(name = "io.github.snaggen.CosmicAppletFortivpn1")]
impl AgentInterface {
    /// Connects the profile `id`. Unless several connections are allowed, another profile's
    /// connection is taken down first.
    fn connect(&self, id: String) -> zbus::fdo::Result<()> {
        let id = id.parse().map_err(invalid)?;
        let _ = self.commands.send(AgentCommand::Connect(id));
        Ok(())
    }

    /// Disconnects the profile `id`, or every profile if `id` is empty.
    fn disconnect(&self, id: String) -> zbus::fdo::Result<()> {
        let id = if id.is_empty() {
            None
        } else {
            Some(id.parse().map_err(invalid)?)
        };
        let _ = self.commands.send(AgentCommand::Disconnect(id));
        Ok(())
    }

    /// Adds or changes a profile. The agent runs the configure helper, which asks for an
    /// admin password; the outcome shows in `Configuring` and `ConfigureError`.
    fn save_profile(
        &self,
        id: String,
        name: String,
        method: String,
        address: String,
    ) -> zbus::fdo::Result<()> {
        let id = id.parse().map_err(invalid)?;
        profile::validate_name(&name).map_err(invalid)?;
        let method = method.parse().map_err(invalid)?;
        address.parse::<Gateway>().map_err(invalid)?;
        let _ = self.commands.send(AgentCommand::SaveProfile {
            id,
            name,
            method,
            address,
        });
        Ok(())
    }

    /// Removes a profile (admin password).
    fn remove_profile(&self, id: String) -> zbus::fdo::Result<()> {
        let id = id.parse().map_err(invalid)?;
        let _ = self.commands.send(AgentCommand::RemoveProfile(id));
        Ok(())
    }

    /// Stops trusting a profile's certificate that does not validate (admin password).
    fn forget_cert(&self, id: String) -> zbus::fdo::Result<()> {
        let id = id.parse().map_err(invalid)?;
        let _ = self.commands.send(AgentCommand::ForgetCert(id));
        Ok(())
    }

    /// Turns reconnecting by itself on or off. A user setting: no password needed.
    fn set_auto_reconnect(&self, enabled: bool) {
        let _ = self.commands.send(AgentCommand::SetAutoReconnect(enabled));
    }

    /// Allows several connections at once, or switches between profiles. A user setting.
    fn set_allow_concurrent(&self, enabled: bool) {
        let _ = self
            .commands
            .send(AgentCommand::SetAllowConcurrent(enabled));
    }

    #[zbus(property)]
    fn auto_reconnect(&self) -> bool {
        self.snapshot.auto_reconnect
    }

    #[zbus(property)]
    fn allow_concurrent(&self) -> bool {
        self.snapshot.allow_concurrent
    }

    #[zbus(property)]
    fn state(&self) -> &str {
        self.snapshot.state.as_str()
    }

    #[zbus(property)]
    fn connections(&self) -> Vec<ConnectionTuple> {
        self.snapshot
            .connections
            .iter()
            .map(ConnectionInfo::to_tuple)
            .collect()
    }

    #[zbus(property)]
    fn profiles(&self) -> Vec<ProfileTuple> {
        self.snapshot
            .profiles
            .iter()
            .map(ProfileInfo::to_tuple)
            .collect()
    }

    #[zbus(property)]
    fn profiles_error(&self) -> &str {
        &self.snapshot.profiles_error
    }

    #[zbus(property)]
    fn configuring(&self) -> bool {
        self.snapshot.configuring
    }

    #[zbus(property)]
    fn configure_error(&self) -> &str {
        &self.snapshot.configure_error
    }
}

/// Replaces the published snapshot and signals the properties that changed.
async fn publish(iface: &InterfaceRef<AgentInterface>, new: Snapshot) -> zbus::Result<()> {
    let mut guard = iface.get_mut().await;
    let old = std::mem::replace(&mut guard.snapshot, new);
    let new = &guard.snapshot;
    let emitter = iface.signal_emitter();
    if old.state != new.state {
        guard.state_changed(emitter).await?;
    }
    if old.connections != new.connections {
        guard.connections_changed(emitter).await?;
    }
    if old.profiles != new.profiles {
        guard.profiles_changed(emitter).await?;
    }
    if old.profiles_error != new.profiles_error {
        guard.profiles_error_changed(emitter).await?;
    }
    if old.configuring != new.configuring {
        guard.configuring_changed(emitter).await?;
    }
    if old.auto_reconnect != new.auto_reconnect {
        guard.auto_reconnect_changed(emitter).await?;
    }
    if old.allow_concurrent != new.allow_concurrent {
        guard.allow_concurrent_changed(emitter).await?;
    }
    if old.configure_error != new.configure_error {
        guard.configure_error_changed(emitter).await?;
    }
    Ok(())
}

/// What the agent's bus task reports.
#[derive(Clone, Debug)]
pub enum BusUpdate {
    /// Serving under [`NAME`]; send snapshots to publish through this sender.
    Ready(mpsc::UnboundedSender<Snapshot>),
    Command(AgentCommand),
    /// Another agent owns the name: this one must exit.
    NameTaken,
    Failed(String),
}

/// Serves the agent interface for the agent's lifetime.
pub fn serve() -> Subscription<BusUpdate> {
    Subscription::run(|| stream::channel(32, run_server))
}

async fn run_server(mut output: cosmic::iced::futures::channel::mpsc::Sender<BusUpdate>) {
    let (commands_tx, mut commands) = mpsc::unbounded_channel();
    let (snapshots_tx, mut snapshots) = mpsc::unbounded_channel();
    let iface = AgentInterface {
        commands: commands_tx,
        snapshot: Snapshot::default(),
    };

    let connection = match zbus::connection::Builder::session()
        .and_then(|builder| builder.serve_at(PATH, iface))
    {
        Ok(builder) => builder.build().await,
        Err(err) => Err(err),
    };
    let connection = match connection {
        Ok(connection) => connection,
        Err(err) => {
            let _ = output.send(BusUpdate::Failed(err.to_string())).await;
            return;
        }
    };
    match connection
        .request_name_with_flags(NAME, RequestNameFlags::DoNotQueue.into())
        .await
    {
        Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => {}
        Ok(_) => {
            let _ = output.send(BusUpdate::NameTaken).await;
            return;
        }
        Err(err) => {
            let _ = output.send(BusUpdate::Failed(err.to_string())).await;
            return;
        }
    }
    let iface = match connection
        .object_server()
        .interface::<_, AgentInterface>(PATH)
        .await
    {
        Ok(iface) => iface,
        Err(err) => {
            let _ = output.send(BusUpdate::Failed(err.to_string())).await;
            return;
        }
    };
    if output.send(BusUpdate::Ready(snapshots_tx)).await.is_err() {
        return;
    }

    loop {
        tokio::select! {
            Some(command) = commands.recv() => {
                if output.send(BusUpdate::Command(command)).await.is_err() {
                    return;
                }
            }
            Some(snapshot) = snapshots.recv() => {
                if let Err(err) = publish(&iface, snapshot).await {
                    tracing::warn!(%err, "could not publish the state");
                }
            }
            else => return,
        }
    }
}

/// Client side, used by the applets.
#[zbus::proxy(
    interface = "io.github.snaggen.CosmicAppletFortivpn1",
    default_service = "io.github.snaggen.CosmicAppletFortivpn",
    default_path = "/io/github/snaggen/CosmicAppletFortivpn"
)]
pub trait Agent {
    fn connect(&self, id: &str) -> zbus::Result<()>;
    fn disconnect(&self, id: &str) -> zbus::Result<()>;
    fn save_profile(&self, id: &str, name: &str, method: &str, address: &str) -> zbus::Result<()>;
    fn remove_profile(&self, id: &str) -> zbus::Result<()>;
    fn forget_cert(&self, id: &str) -> zbus::Result<()>;
    fn set_auto_reconnect(&self, enabled: bool) -> zbus::Result<()>;
    fn set_allow_concurrent(&self, enabled: bool) -> zbus::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn state_names_round_trip() {
        for state in [
            State::Disconnected,
            State::Connecting,
            State::WaitingForLogin,
            State::Connected,
            State::Disconnecting,
            State::CertUntrusted,
            State::Failed,
            State::Reconnecting,
        ] {
            assert_eq!(State::parse(state.as_str()), state);
        }
        assert_eq!(State::parse("something-new"), State::Failed);
    }

    fn profile() -> Profile {
        Profile::parse_config(
            "ace".parse().unwrap(),
            "name = ACE\nmethod = saml\nhost = vpn.example.com\nport = 443\n",
        )
        .unwrap()
    }

    fn id(s: &str) -> ProfileId {
        s.parse().unwrap()
    }

    #[test]
    fn connection_from_status() {
        let failed =
            ConnectionInfo::new(&id("ace"), &Status::Failed(Failure::Other("boom".into())))
                .with_tunnel(
                    Some("192.0.2.1"),
                    Traffic {
                        received: 1,
                        ..Traffic::default()
                    },
                );
        assert_eq!(failed.state, State::Failed);
        assert_eq!(failed.failure, "other");
        assert_eq!(failed.failure_detail, "boom");
        // Address and traffic only while connected.
        assert_eq!(failed.address, "");
        assert_eq!(failed.traffic, Traffic::default());

        let connected = ConnectionInfo::new(
            &id("ace"),
            &Status::Connected {
                since: Instant::now(),
            },
        )
        .with_tunnel(
            Some("192.0.2.1"),
            Traffic {
                received: 7,
                ..Traffic::default()
            },
        );
        assert_eq!(connected.state, State::Connected);
        assert!(connected.connected_since > 0);
        assert_eq!(connected.address, "192.0.2.1");
        assert_eq!(connected.traffic.received, 7);
        assert_eq!(
            ConnectionInfo::new(&id("x"), &Status::Failed(Failure::Conflict(Conflict::Dns)))
                .failure,
            "conflict-dns"
        );
    }

    #[test]
    fn reconnecting_shows_until_connected() {
        let failed = ConnectionInfo::new(&id("ace"), &Status::Failed(Failure::Lost));
        assert_eq!(
            failed.clone().with_reconnect(true).state,
            State::Reconnecting
        );
        assert_eq!(failed.with_reconnect(false).state, State::Failed);
        let connected = ConnectionInfo::new(
            &id("ace"),
            &Status::Connected {
                since: Instant::now(),
            },
        );
        assert_eq!(connected.with_reconnect(true).state, State::Connected);
    }

    #[test]
    fn panel_state_prefers_a_tunnel_that_is_up() {
        let info = |state| ConnectionInfo {
            state,
            ..ConnectionInfo::default()
        };
        assert_eq!(Snapshot::new(vec![]).state, State::Disconnected);
        let failed_then_up = vec![info(State::Failed), info(State::Connected)];
        assert_eq!(Snapshot::new(failed_then_up).state, State::Connected);
        let recent_first = vec![
            info(State::Disconnected),
            info(State::Connecting),
            info(State::Failed),
        ];
        assert_eq!(Snapshot::new(recent_first).state, State::Connecting);
    }

    #[test]
    fn snapshot_round_trips_through_properties() {
        let profiles = [profile()];
        let connection = ConnectionInfo {
            id: "ace".into(),
            state: State::Connected,
            connected_since: 42,
            address: "192.0.2.1".into(),
            traffic: Traffic {
                received: 1,
                sent: 2,
                receive_rate: 3,
                send_rate: 4,
            },
            failure: String::new(),
            failure_detail: String::new(),
        };
        let snapshot = Snapshot::new(vec![connection])
            .with_profiles(&profiles, None)
            .with_configure(true, Some("denied"))
            .with_settings(true, true);
        let value = |v: zbus::zvariant::Value<'_>| OwnedValue::try_from(v).unwrap();
        let connections: Vec<ConnectionTuple> = snapshot
            .connections
            .iter()
            .map(ConnectionInfo::to_tuple)
            .collect();
        let profile_list: Vec<ProfileTuple> = snapshot
            .profiles
            .iter()
            .map(ProfileInfo::to_tuple)
            .collect();
        let props: HashMap<String, OwnedValue> = [
            ("State", value(snapshot.state.as_str().into())),
            ("Connections", value(connections.into())),
            ("Profiles", value(profile_list.into())),
            ("ProfilesError", value("".into())),
            ("Configuring", value(true.into())),
            ("ConfigureError", value("denied".into())),
            ("AutoReconnect", value(true.into())),
            ("AllowConcurrent", value(true.into())),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
        assert_eq!(Snapshot::from_properties(&props), snapshot);
        assert_eq!(snapshot.profile_name("ace"), "ACE");
        assert_eq!(snapshot.profile_name("gone"), "gone");
        assert_eq!(
            snapshot.connection("ace").map(|c| c.state),
            Some(State::Connected)
        );
    }
}
