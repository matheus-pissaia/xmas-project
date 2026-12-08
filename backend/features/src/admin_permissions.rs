include!(concat!(env!("OUT_DIR"), "/admin_rpcs.rs"));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    SelfService,
    Permissioned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Session {
    None,
    Required,
}

impl Rpc {
    #[must_use]
    pub const fn permission(
        self,
    ) -> Option<database::queries::admin_user_permissions::PermissionMethod> {
        match self {
            Self::SignIn
            | Self::SignOut
            | Self::ChangePassword
            | Self::WhoAmI
            | Self::EnrolTotp
            | Self::ConfirmTotp
            | Self::RemoveTotp
            | Self::BeginAddPasskey
            | Self::FinishAddPasskey
            | Self::ListPasskeys
            | Self::RemovePasskey
            | Self::BeginPasskeySignIn
            | Self::FinishPasskeySignIn
            | Self::BeginPasskeyStepUp => None,
            Self::GrantPermission => {
                Some(database::queries::admin_user_permissions::PermissionMethod::GrantPermission)
            },
            Self::RevokePermission => {
                Some(database::queries::admin_user_permissions::PermissionMethod::RevokePermission)
            },
            Self::ListPermissions => {
                Some(database::queries::admin_user_permissions::PermissionMethod::ListPermissions)
            },
            Self::SetCronEnabled => {
                Some(database::queries::admin_user_permissions::PermissionMethod::SetCronEnabled)
            },
            Self::ListCrons => {
                Some(database::queries::admin_user_permissions::PermissionMethod::ListCrons)
            },
        }
    }

    #[must_use]
    pub const fn access(self) -> Access {
        match self.permission() {
            Some(_) => Access::Permissioned,
            None => Access::SelfService,
        }
    }

    #[must_use]
    pub const fn session(self) -> Session {
        match self {
            Self::SignIn | Self::BeginPasskeySignIn | Self::FinishPasskeySignIn => Session::None,
            Self::SignOut
            | Self::ChangePassword
            | Self::WhoAmI
            | Self::EnrolTotp
            | Self::ConfirmTotp
            | Self::RemoveTotp
            | Self::BeginAddPasskey
            | Self::FinishAddPasskey
            | Self::ListPasskeys
            | Self::RemovePasskey
            | Self::BeginPasskeyStepUp
            | Self::GrantPermission
            | Self::RevokePermission
            | Self::ListPermissions
            | Self::SetCronEnabled
            | Self::ListCrons => Session::Required,
        }
    }

    #[must_use]
    pub const fn method(self) -> database::queries::admin_logs::Method {
        match database::queries::admin_logs::Method::new(
            database::queries::admin_logs::SERVICE,
            self.name(),
        ) {
            Ok(method) => method,
            #[expect(
                clippy::panic,
                reason = "the check below of every RPC's name keeps it from running"
            )]
            Err(_) => panic!("an Admin RPC's name makes a method of admin_method"),
        }
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rpc| rpc.name() == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permission(database::queries::admin_user_permissions::PermissionMethod);

const _: () = {
    let mut permissioned = 0;
    let mut index = 0;
    while index < Rpc::ALL.len() {
        let rpc = Rpc::ALL[index];
        if rpc.permission().is_some() {
            assert!(
                matches!(rpc.session(), Session::Required),
                "every permissioned RPC requires a session"
            );
            permissioned += 1;
        }
        index += 1;
    }
    assert!(
        permissioned == database::queries::admin_user_permissions::PermissionMethod::ALL.len(),
        "every permission method is a permissioned RPC's"
    );
};

impl Permission {
    pub const GRANT: Self =
        Self(database::queries::admin_user_permissions::PermissionMethod::GrantPermission);

    pub const REVOKE: Self =
        Self(database::queries::admin_user_permissions::PermissionMethod::RevokePermission);

    pub const LIST: Self =
        Self(database::queries::admin_user_permissions::PermissionMethod::ListPermissions);

    pub const SET_CRON_ENABLED: Self =
        Self(database::queries::admin_user_permissions::PermissionMethod::SetCronEnabled);

    pub const LIST_CRONS: Self =
        Self(database::queries::admin_user_permissions::PermissionMethod::ListCrons);

    #[must_use]
    pub const fn from_rpc(rpc: Rpc) -> Option<Self> {
        match rpc.permission() {
            Some(method) => Some(Self(method)),
            None => None,
        }
    }

    pub fn from_path(path: &str) -> Result<Self, NotAPermission> {
        let name = database::queries::admin_logs::Method::name_of_path(path);
        let rpc = name.and_then(Rpc::named).ok_or(NotAPermission::NoRpc)?;
        Self::from_rpc(rpc).ok_or(NotAPermission::SelfService)
    }

    #[must_use]
    pub fn path(self) -> String {
        self.method().to_string()
    }

    #[must_use]
    pub const fn method(self) -> database::queries::admin_user_permissions::PermissionMethod {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAPermission {
    NoRpc,
    SelfService,
}

impl std::fmt::Display for NotAPermission {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let service = database::queries::admin_logs::SERVICE;
        match self {
            Self::NoRpc => write!(formatter, "a permission is the path of an RPC, /{service}/Name"),
            Self::SelfService => {
                formatter.write_str("every signed-in admin may call that RPC, so it is no grant")
            },
        }
    }
}

impl std::error::Error for NotAPermission {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Check {
    Permitted,
    Forbidden,
    NoSession,
    MustChangePassword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Checked {
    Permitted,
    Forbidden,
    MustChangePassword,
}

impl From<Checked> for Check {
    fn from(checked: Checked) -> Self {
        match checked {
            Checked::Permitted => Self::Permitted,
            Checked::Forbidden => Self::Forbidden,
            Checked::MustChangePassword => Self::MustChangePassword,
        }
    }
}

pub(crate) enum Gated {
    NoSession,
    Ended(database::types::AdminSessionId),
    Checked { session_id: database::types::AdminSessionId, checked: Checked },
}

pub(crate) async fn gate(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
    permission: Permission,
) -> Result<Gated, database::Error> {
    match crate::admin_sessions::seen(connection, digest).await? {
        crate::admin_sessions::Seen::NoSession => Ok(Gated::NoSession),
        crate::admin_sessions::Seen::Ended(session_id) => Ok(Gated::Ended(session_id)),
        crate::admin_sessions::Seen::Open(open) => {
            let checked = checked(connection, open.admin(), permission).await?;
            Ok(Gated::Checked { session_id: open.id(), checked })
        },
    }
}

pub(crate) async fn checked(
    connection: &mut database::ReadConnection<'_>,
    admin: &database::queries::admin_users::ActiveAdmin,
    permission: Permission,
) -> Result<Checked, database::Error> {
    if crate::admin_sessions::password_must_change(admin.password()) {
        return Ok(Checked::MustChangePassword);
    }
    let live = database::queries::admin_user_permissions::live(
        connection,
        admin.id(),
        permission.method(),
    );
    Ok(if live.await?.is_some() { Checked::Permitted } else { Checked::Forbidden })
}

type Rechecked<'fresh> = std::ops::ControlFlow<Refused, crate::admin_step_up::Rechecked<'fresh>>;

async fn fresh_admin<'fresh>(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
    fresh: &'fresh crate::admin_step_up::Fresh,
    permission: Permission,
) -> Result<Rechecked<'fresh>, database::Error> {
    let fresh_admin = match crate::admin_step_up::fresh_admin(connection, digest, fresh).await? {
        std::ops::ControlFlow::Continue(fresh_admin) => fresh_admin,
        std::ops::ControlFlow::Break(refused) => {
            return Ok(std::ops::ControlFlow::Break(Refused::StepUp(refused)));
        },
    };
    let live = database::queries::admin_user_permissions::live(
        connection,
        fresh_admin.admin().id(),
        permission.method(),
    );
    if live.await?.is_none() {
        return Ok(std::ops::ControlFlow::Break(Refused::Forbidden));
    }
    Ok(std::ops::ControlFlow::Continue(fresh_admin))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    StepUp(crate::admin_step_up::Refused),
    Forbidden,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub admin: database::types::Uuidv7,
    pub permission: Permission,
    pub expiry: database::queries::admin_user_permissions::Expiry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum GrantOutcome {
    Granted,
    Refused(Refused),
    NoAdmin,
    ToOneself,
    AlreadyGranted,
    Expiry(database::queries::admin_user_permissions::NotAnExpiry),
}

pub async fn grant(
    database: &database::Pool,
    keys: &crate::admin_step_up::Keys<'_, impl seal::Open>,
    token: &crate::admin_sessions::Token,
    proof: crate::admin_step_up::Proof,
    grant: Grant,
) -> Result<GrantOutcome, crate::admin_sessions::Error> {
    let fresh = match crate::admin_step_up::prove(database, keys, token, proof).await? {
        std::ops::ControlFlow::Continue(fresh) => fresh,
        std::ops::ControlFlow::Break(refused) => {
            return Ok(GrantOutcome::Refused(Refused::StepUp(refused)));
        },
    };
    let digest = token.digest();
    let granted = database
        .write(async move |connection| record_grant(connection, &digest, &fresh, grant).await);
    Ok(granted.await?)
}

async fn record_grant(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
    fresh: &crate::admin_step_up::Fresh,
    grant: Grant,
) -> Result<GrantOutcome, database::Error> {
    let Grant { admin, permission, expiry } = grant;
    let granting = match fresh_admin(connection, digest, fresh, Permission::GRANT).await? {
        std::ops::ControlFlow::Continue(granting) => granting,
        std::ops::ControlFlow::Break(refused) => return Ok(GrantOutcome::Refused(refused)),
    };
    let step_up = database::queries::admin_user_auth_attempts::StepUp::GrantPermission;
    let judged = crate::admin_step_up::judge(connection, &granting, step_up);
    let passed = match judged.await? {
        std::ops::ControlFlow::Continue(passed) => passed,
        std::ops::ControlFlow::Break(refused) => {
            return Ok(GrantOutcome::Refused(Refused::StepUp(refused)));
        },
    };
    let expires_at = match expiry.check(connection.now()) {
        Ok(expires_at) => expires_at,
        Err(error) => return Ok(GrantOutcome::Expiry(error)),
    };
    let found = database::queries::admin_users::find_by_public_id(connection, admin).await?;
    let Some(holder) = found.and_then(database::queries::admin_users::Admin::active) else {
        return Ok(GrantOutcome::NoAdmin);
    };
    if holder.id() == granting.admin().id() {
        return Ok(GrantOutcome::ToOneself);
    }
    let method = permission.method();
    let already =
        database::queries::admin_user_permissions::granted(connection, holder.id(), method);
    if already.await?.is_some() {
        return Ok(GrantOutcome::AlreadyGranted);
    }
    crate::admin_step_up::record_passed(connection, passed).await?;
    let granted = database::queries::admin_user_permissions::grant(
        connection,
        holder.id(),
        method,
        granting.admin().id(),
        expires_at,
    )
    .await?;
    let live = database::queries::admin_user_permissions::live(connection, holder.id(), method);
    assert_eq!(live.await?, Some(granted), "the grant made is the one live grant");
    Ok(GrantOutcome::Granted)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revoke {
    pub admin: database::types::Uuidv7,
    pub permission: Permission,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum RevokeOutcome {
    Revoked,
    Refused(Refused),
    NoAdmin,
    NoLiveGrant,
}

pub async fn revoke(
    database: &database::Pool,
    keys: &crate::admin_step_up::Keys<'_, impl seal::Open>,
    token: &crate::admin_sessions::Token,
    proof: crate::admin_step_up::Proof,
    revoke: Revoke,
) -> Result<RevokeOutcome, crate::admin_sessions::Error> {
    let fresh = match crate::admin_step_up::prove(database, keys, token, proof).await? {
        std::ops::ControlFlow::Continue(fresh) => fresh,
        std::ops::ControlFlow::Break(refused) => {
            return Ok(RevokeOutcome::Refused(Refused::StepUp(refused)));
        },
    };
    let digest = token.digest();
    let revoked = database
        .write(async move |connection| record_revoke(connection, &digest, &fresh, revoke).await);
    Ok(revoked.await?)
}

async fn record_revoke(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
    fresh: &crate::admin_step_up::Fresh,
    revoke: Revoke,
) -> Result<RevokeOutcome, database::Error> {
    let Revoke { admin, permission } = revoke;
    let revoking = match fresh_admin(connection, digest, fresh, Permission::REVOKE).await? {
        std::ops::ControlFlow::Continue(revoking) => revoking,
        std::ops::ControlFlow::Break(refused) => return Ok(RevokeOutcome::Refused(refused)),
    };
    let step_up = database::queries::admin_user_auth_attempts::StepUp::RevokePermission;
    let judged = crate::admin_step_up::judge(connection, &revoking, step_up);
    let passed = match judged.await? {
        std::ops::ControlFlow::Continue(passed) => passed,
        std::ops::ControlFlow::Break(refused) => {
            return Ok(RevokeOutcome::Refused(Refused::StepUp(refused)));
        },
    };
    let found = database::queries::admin_users::find_by_public_id(connection, admin).await?;
    let Some(holder) = found.and_then(database::queries::admin_users::Admin::active) else {
        return Ok(RevokeOutcome::NoAdmin);
    };
    let method = permission.method();
    let live = database::queries::admin_user_permissions::live(connection, holder.id(), method);
    let Some(revoked) = live.await? else {
        return Ok(RevokeOutcome::NoLiveGrant);
    };
    crate::admin_step_up::record_passed(connection, passed).await?;
    database::queries::admin_user_permissions::revoke(connection, revoked, revoking.admin().id())
        .await?;
    let live = database::queries::admin_user_permissions::live(connection, holder.id(), method);
    assert_eq!(live.await?, None, "{}: the revoked grant was the one live", *revoked);
    Ok(RevokeOutcome::Revoked)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed {
    pub permission: Permission,
    pub granted_at: time::OffsetDateTime,
    pub granter: database::queries::admin_user_permissions::Granter<database::types::Uuidv7>,
    pub revocation:
        Option<database::queries::admin_user_permissions::Revocation<database::types::Uuidv7>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub grants: Vec<Listed>,
    pub next_after: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum ListOutcome {
    Listed(Page),
    NoSession,
    MustChangePassword,
    Forbidden,
    NoAdmin,
}

pub async fn list(
    database: &database::Pool,
    token: &crate::admin_sessions::Token,
    admin: database::types::Uuidv7,
    after: Option<i64>,
) -> Result<ListOutcome, database::Error> {
    let digest = token.digest();
    let listed = database.write(async move |connection| {
        let Some(reader) = crate::admin_sessions::authenticated(connection, &digest).await? else {
            return Ok(ListOutcome::NoSession);
        };
        match checked(connection, &reader, Permission::LIST).await? {
            Checked::Permitted => {},
            Checked::Forbidden => return Ok(ListOutcome::Forbidden),
            Checked::MustChangePassword => return Ok(ListOutcome::MustChangePassword),
        }
        let found = database::queries::admin_users::find_by_public_id(connection, admin).await?;
        let Some(holder) = found else {
            return Ok(ListOutcome::NoAdmin);
        };
        let page = database::queries::admin_user_permissions::list_granted_to(
            connection, holder.id, after,
        );
        let page = page.await?;
        let next_after = page.more_after().map(|grant| *grant.id);
        let mut admin_user_ids: Vec<database::types::AdminUserId> = page
            .rows()
            .iter()
            .flat_map(|grant| {
                let granter = match grant.granter {
                    database::queries::admin_user_permissions::Granter::AtCreation => None,
                    database::queries::admin_user_permissions::Granter::Admin { by, .. } => {
                        Some(by)
                    },
                };
                [granter, grant.revocation.map(|revocation| revocation.by)]
            })
            .flatten()
            .collect();
        admin_user_ids.sort_unstable_by_key(|id| **id);
        admin_user_ids.dedup();
        let named = database::queries::admin_users::public_ids(connection, &admin_user_ids);
        let named = named.await?;
        let public_id = |id: database::types::AdminUserId| {
            let found = named.iter().find(|named| named.id == id);
            found.map_or_else(
                || unreachable!("{}: a grant's admin exists", *id),
                |named| named.public_id,
            )
        };
        let grants = page
            .into_rows()
            .into_iter()
            .map(|grant| {
                let database::queries::admin_user_permissions::Grant {
                    id: _,
                    method,
                    granted_at,
                    granter,
                    revocation,
                } = grant;
                let granter = match granter {
                    database::queries::admin_user_permissions::Granter::AtCreation => {
                        database::queries::admin_user_permissions::Granter::AtCreation
                    },
                    database::queries::admin_user_permissions::Granter::Admin { by, expiry } => {
                        let by = public_id(by);
                        database::queries::admin_user_permissions::Granter::Admin { by, expiry }
                    },
                };
                let revocation = revocation.map(|revocation| {
                    database::queries::admin_user_permissions::Revocation {
                        at: revocation.at,
                        by: public_id(revocation.by),
                    }
                });
                let permission = Permission(method);
                Listed { permission, granted_at, granter, revocation }
            })
            .collect();
        Ok(ListOutcome::Listed(Page { grants, next_after }))
    });
    listed.await
}

#[cfg(test)]
pub(crate) mod tests {
    const OTHER: &str = "other@example.com";

    const THIRD: &str = "third@example.com";

    const READER: &str = "reader@example.com";

    fn rpc(name: &str) -> crate::admin_permissions::Rpc {
        crate::admin_permissions::Rpc::named(name).unwrap()
    }

    fn permission(name: &str) -> crate::admin_permissions::Permission {
        crate::admin_permissions::Permission::from_rpc(rpc(name)).unwrap()
    }

    fn path(name: &str) -> String {
        format!("/{}/{name}", database::queries::admin_logs::SERVICE)
    }

    pub(crate) struct Signed {
        pub(crate) token: crate::admin_sessions::Token,
        pub(crate) public_id: database::types::Uuidv7,
    }

    async fn public_id(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
    ) -> database::types::Uuidv7 {
        let crate::admin_sessions::AuthenticateOutcome::Full(session) =
            setup.authenticated(token).await
        else {
            panic!("no full session");
        };
        session.public_id()
    }

    pub(crate) async fn first(setup: &crate::admin_sessions::tests::Setup) -> Signed {
        let token = crate::admin_totp::tests::full(setup).await;
        let public_id = public_id(setup, &token).await;
        Signed { token, public_id }
    }

    pub(crate) struct Issued {
        pub(crate) signed_in: crate::admin_sessions::SignedIn,
        password: String,
        may_grant: bool,
    }

    pub(crate) async fn issued(setup: &crate::admin_sessions::tests::Setup, email: &str) -> Issued {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let email = crate::admins::Email::try_from(email.to_owned()).unwrap();
        let prepared =
            crate::admins::prepare(&setup.database, &setup.hasher, &cipher, &indexes, &email);
        let crate::admins::PrepareOutcome::Prepared(prepared) = prepared.await.unwrap() else {
            panic!("the email is taken");
        };
        let password = prepared.password().expose().to_owned();
        let host =
            database::queries::admin_users::Host::try_from("scaffold-7d9f8b6c4-x2k8q".to_owned())
                .unwrap();
        let created = crate::admins::create(&setup.database, prepared, &host);
        let crate::admins::CreateOutcome::Created(created) = created.await.unwrap() else {
            panic!("the email is taken");
        };
        let email = email.as_str().to_owned();
        let nothing = crate::admin_totp::Offered::Nothing;
        let signed_in = setup.sign_in_with(&email, &password, nothing).await.unwrap();
        let crate::admin_sessions::SignInOutcome::SignedIn(signed_in) = signed_in else {
            panic!("refused");
        };
        Issued { signed_in, password, may_grant: created.may_grant }
    }

    async fn made(setup: &crate::admin_sessions::tests::Setup, email: &str) -> bool {
        let Issued { signed_in, password, may_grant } = issued(setup, email).await;
        setup.pass(std::time::Duration::from_secs(1));
        let nothing = crate::admin_totp::Offered::Nothing;
        let changed = setup
            .change_with(&signed_in.token, &password, nothing, crate::admin_sessions::tests::NEW)
            .await;
        assert!(matches!(changed, crate::admin_sessions::ChangePasswordOutcome::Changed));
        may_grant
    }

    pub(crate) async fn other(setup: &crate::admin_sessions::tests::Setup, email: &str) -> Signed {
        made(setup, email).await;
        signed_in(setup, email).await
    }

    async fn signed_in(setup: &crate::admin_sessions::tests::Setup, email: &str) -> Signed {
        let nothing = crate::admin_totp::Offered::Nothing;
        let signed_in =
            setup.sign_in_with(email, crate::admin_sessions::tests::NEW, nothing).await.unwrap();
        let crate::admin_sessions::SignInOutcome::SignedIn(signed_in) = signed_in else {
            panic!("refused");
        };
        let public_id = public_id(setup, &signed_in.token).await;
        Signed { token: signed_in.token, public_id }
    }

    fn signed(
        password: &str,
        offered: crate::admin_totp::Offered,
    ) -> crate::admin_step_up::Credentials {
        crate::admin_step_up::Credentials {
            password: password::Password::try_from(password.to_owned()).unwrap(),
            offered,
            client_address: crate::admin_sessions::tests::client_address(),
        }
    }

    async fn grant_with(
        setup: &crate::admin_sessions::tests::Setup,
        by: &Signed,
        credentials: crate::admin_step_up::Credentials,
        grant: crate::admin_permissions::Grant,
    ) -> crate::admin_permissions::GrantOutcome {
        let proof = crate::admin_step_up::Proof::Password(credentials);
        grant_by(setup, by, proof, grant).await
    }

    async fn grant_by(
        setup: &crate::admin_sessions::tests::Setup,
        by: &Signed,
        proof: crate::admin_step_up::Proof,
        grant: crate::admin_permissions::Grant,
    ) -> crate::admin_permissions::GrantOutcome {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let relying_party = crate::admin_step_up::tests::relying_party();
        let keys = crate::admin_step_up::Keys {
            hasher: &setup.hasher,
            cipher: &cipher,
            indexes: &indexes,
            relying_party: &relying_party,
        };
        let granted =
            crate::admin_permissions::grant(&setup.database, &keys, &by.token, proof, grant);
        granted.await.unwrap()
    }

    async fn grant(
        setup: &crate::admin_sessions::tests::Setup,
        by: &Signed,
        to: database::types::Uuidv7,
        name: &str,
        expiry: database::queries::admin_user_permissions::Expiry,
    ) -> crate::admin_permissions::GrantOutcome {
        let nothing = crate::admin_totp::Offered::Nothing;
        let signed_in = signed(crate::admin_sessions::tests::NEW, nothing);
        let grant =
            crate::admin_permissions::Grant { admin: to, permission: permission(name), expiry };
        grant_with(setup, by, signed_in, grant).await
    }

    fn unknown() -> database::types::Uuidv7 {
        let uuid = uuid::Uuid::parse_str("01900000-0000-7000-8000-000000000000").unwrap();
        database::types::Uuidv7::try_from(uuid).unwrap()
    }

    const NEVER: database::queries::admin_user_permissions::Expiry =
        database::queries::admin_user_permissions::Expiry::Never;

    async fn revoke_with(
        setup: &crate::admin_sessions::tests::Setup,
        by: &Signed,
        password: &str,
        from: database::types::Uuidv7,
        name: &str,
    ) -> crate::admin_permissions::RevokeOutcome {
        let nothing = crate::admin_totp::Offered::Nothing;
        let proof = crate::admin_step_up::Proof::Password(signed(password, nothing));
        revoke_by(setup, by, proof, from, name).await
    }

    async fn revoke_by(
        setup: &crate::admin_sessions::tests::Setup,
        by: &Signed,
        proof: crate::admin_step_up::Proof,
        from: database::types::Uuidv7,
        name: &str,
    ) -> crate::admin_permissions::RevokeOutcome {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let relying_party = crate::admin_step_up::tests::relying_party();
        let keys = crate::admin_step_up::Keys {
            hasher: &setup.hasher,
            cipher: &cipher,
            indexes: &indexes,
            relying_party: &relying_party,
        };
        let revoke = crate::admin_permissions::Revoke { admin: from, permission: permission(name) };
        let revoked =
            crate::admin_permissions::revoke(&setup.database, &keys, &by.token, proof, revoke);
        revoked.await.unwrap()
    }

    async fn check(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
        name: &str,
    ) -> crate::admin_permissions::Check {
        let call = crate::admin_logs::Call {
            token: Some(token),
            method: rpc(name).method(),
            body: b"",
            trace_id: None,
        };
        let cipher = seal::testing::cipher();
        let opened =
            crate::admin_logs::open_permissioned(&setup.database, &cipher, call, permission(name));
        let (opened, check) = opened.await.unwrap();
        let code = database::queries::admin_logs::Code::Ok;
        crate::admin_logs::answer(&setup.database, opened, code).await.unwrap();
        check
    }

    async fn grants(setup: &crate::admin_sessions::tests::Setup) -> Vec<String> {
        let select = "SELECT concat_ws(' ', admin_user_id, method,
                        coalesce(granted_by_admin_user_id::text, 'creation'),
                        CASE WHEN expires_at IS NULL THEN 'never' ELSE 'expires' END,
                        coalesce(revoked_by_admin_user_id::text, 'unrevoked'))
                      FROM admin_user_permissions ORDER BY id";
        let rows = setup.client.query(select, &[]).await.unwrap();
        rows.iter().map(|row| row.get(0)).collect()
    }

    #[test]
    fn the_admin_s_own_session_and_factors_are_self_service_and_every_other_rpc_permissioned() {
        let self_service = [
            "SignIn",
            "SignOut",
            "ChangePassword",
            "WhoAmI",
            "EnrolTotp",
            "ConfirmTotp",
            "RemoveTotp",
            "BeginAddPasskey",
            "FinishAddPasskey",
            "ListPasskeys",
            "RemovePasskey",
            "BeginPasskeySignIn",
            "FinishPasskeySignIn",
            "BeginPasskeyStepUp",
        ];
        let permissioned = [
            "GrantPermission",
            "RevokePermission",
            "ListPermissions",
            "SetCronEnabled",
            "ListCrons",
        ];

        let names: Vec<&str> =
            crate::admin_permissions::Rpc::ALL.iter().map(|rpc| rpc.name()).collect();

        assert_eq!(names, [self_service.as_slice(), permissioned.as_slice()].concat());
        for rpc in crate::admin_permissions::Rpc::ALL {
            assert_eq!(rpc.method().name(), rpc.name());
        }
        for name in self_service {
            let access = rpc(name).access();
            assert_eq!(access, crate::admin_permissions::Access::SelfService, "{name}");
            assert_eq!(crate::admin_permissions::Permission::from_rpc(rpc(name)), None);
        }
        for name in permissioned {
            let access = rpc(name).access();
            assert_eq!(access, crate::admin_permissions::Access::Permissioned, "{name}");
            assert_eq!(permission(name).method().name(), name);
            let found = database::queries::admin_user_permissions::PermissionMethod::named(name);
            assert_eq!(found, Some(permission(name).method()), "{name}");
            assert_eq!(rpc(name).method().name(), name);
        }
        assert_eq!(crate::admin_permissions::Rpc::named("Nothing"), None);
        assert_eq!(crate::admin_permissions::Permission::GRANT, permission("GrantPermission"));
        assert_eq!(crate::admin_permissions::Permission::REVOKE, permission("RevokePermission"));
        assert_eq!(
            crate::admin_permissions::Permission::SET_CRON_ENABLED,
            permission("SetCronEnabled")
        );
    }

    #[test]
    fn a_grant_names_the_full_path_of_a_permissioned_rpc() {
        for name in [
            "GrantPermission",
            "RevokePermission",
            "ListPermissions",
            "SetCronEnabled",
            "ListCrons",
        ] {
            let found = crate::admin_permissions::Permission::from_path(&path(name));
            assert_eq!(found, Ok(permission(name)), "{name}");
            assert_eq!(permission(name).path(), path(name), "{name}");
        }
        for self_service in ["SignIn", "WhoAmI", "RemoveTotp", "FinishAddPasskey"] {
            let found = crate::admin_permissions::Permission::from_path(&path(self_service));
            assert_eq!(found, Err(crate::admin_permissions::NotAPermission::SelfService));
        }
        for no_rpc in [
            "",
            "/",
            "GrantPermission",
            "/GrantPermission",
            "scaffold.admin.v1.AdminService/GrantPermission",
            "/scaffold.admin.v1.AdminService/",
            "/scaffold.admin.v1.AdminService/grantPermission",
            "/scaffold.admin.v1.AdminService/GrantPermission/",
            "/scaffold.admin.v1.AdminService//GrantPermission",
            "/scaffold.v1.Scaffold/GrantPermission",
            "/scaffold.admin.v1.AdminServiceX/GrantPermission",
            "/scaffold.admin.v1.AdminService/Nothing",
        ] {
            let found = crate::admin_permissions::Permission::from_path(no_rpc);
            assert_eq!(found, Err(crate::admin_permissions::NotAPermission::NoRpc), "{no_rpc}");
        }
    }

    #[tokio::test]
    async fn the_first_admin_holds_grant_permission_alone_and_a_later_one_holds_nothing() {
        let setup = crate::admin_sessions::tests::setup().await;

        let later = made(&setup, OTHER).await;

        assert!(!later);
        assert_eq!(
            grants(&setup).await,
            [format!("1 {} creation never unrevoked", path("GrantPermission"))]
        );
        let first = first(&setup).await;
        let other = signed_in(&setup, OTHER).await;
        for name in ["GrantPermission", "RevokePermission", "ListPermissions"] {
            let expected = if name == "GrantPermission" {
                crate::admin_permissions::Check::Permitted
            } else {
                crate::admin_permissions::Check::Forbidden
            };
            assert_eq!(check(&setup, &first.token, name).await, expected, "{name}");
            let forbidden = crate::admin_permissions::Check::Forbidden;
            assert_eq!(check(&setup, &other.token, name).await, forbidden, "{name}");
        }
    }

    #[tokio::test]
    async fn an_admin_is_made_with_grant_permission_whenever_no_active_admin_holds_it() {
        let setup = crate::admin_sessions::tests::setup().await;
        let indexes = blind_index::testing::indexes();
        let email =
            crate::admins::Email::try_from(crate::admin_sessions::tests::EMAIL.to_owned()).unwrap();

        let deactivated = crate::admin_sessions::deactivate(&setup.database, &indexes, &email);
        assert!(matches!(
            deactivated.await.unwrap(),
            crate::admin_sessions::DeactivateOutcome::Deactivated
        ));
        let after_deactivation = made(&setup, OTHER).await;
        let after_that = made(&setup, THIRD).await;

        assert!(after_deactivation);
        assert!(!after_that);
        let other = signed_in(&setup, OTHER).await;
        let third = signed_in(&setup, THIRD).await;
        let expires = setup.clock.lock().unwrap().to_owned() + time::Duration::hours(1);
        let expiry = database::queries::admin_user_permissions::Expiry::At(expires);
        let granted = grant(&setup, &other, third.public_id, "GrantPermission", expiry).await;
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
        let revoke = grant(&setup, &third, other.public_id, "RevokePermission", NEVER).await;
        assert_eq!(revoke, crate::admin_permissions::GrantOutcome::Granted);
        let new = crate::admin_sessions::tests::NEW;
        let revoked = revoke_with(&setup, &other, new, other.public_id, "GrantPermission").await;
        assert_eq!(revoked, crate::admin_permissions::RevokeOutcome::Revoked);
        setup.pass(std::time::Duration::from_secs(3600));
        let lapsed = made(&setup, "fourth@example.com").await;
        assert!(lapsed, "the one live grant expired");
    }

    #[tokio::test]
    async fn a_grant_permits_from_the_next_check_and_its_expiry_or_its_revoke_ends_it() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        let forbidden = crate::admin_permissions::Check::Forbidden;
        let permitted = crate::admin_permissions::Check::Permitted;
        let soon = setup.clock.lock().unwrap().to_owned() + time::Duration::minutes(10);
        let expiry = database::queries::admin_user_permissions::Expiry::At(soon);

        assert_eq!(check(&setup, &other.token, "ListPermissions").await, forbidden);
        let granted = grant(&setup, &first, other.public_id, "ListPermissions", expiry).await;
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
        assert_eq!(check(&setup, &other.token, "ListPermissions").await, permitted);
        setup.pass(std::time::Duration::from_secs(599));
        assert_eq!(check(&setup, &other.token, "ListPermissions").await, permitted);
        setup.pass(std::time::Duration::from_secs(1));
        assert_eq!(check(&setup, &other.token, "ListPermissions").await, forbidden);

        let again = grant(&setup, &first, other.public_id, "ListPermissions", NEVER).await;
        assert_eq!(again, crate::admin_permissions::GrantOutcome::Granted);
        let for_granting = grant(&setup, &first, other.public_id, "GrantPermission", NEVER).await;
        assert_eq!(for_granting, crate::admin_permissions::GrantOutcome::Granted);
        let for_revoking = grant(&setup, &other, first.public_id, "RevokePermission", NEVER).await;
        assert_eq!(for_revoking, crate::admin_permissions::GrantOutcome::Granted);
        assert_eq!(check(&setup, &other.token, "ListPermissions").await, permitted);
        let new = crate::admin_sessions::tests::NEW;
        let revoked = revoke_with(&setup, &first, new, other.public_id, "ListPermissions").await;
        assert_eq!(revoked, crate::admin_permissions::RevokeOutcome::Revoked);
        assert_eq!(check(&setup, &other.token, "ListPermissions").await, forbidden);
        let twice = revoke_with(&setup, &first, new, other.public_id, "ListPermissions").await;
        assert_eq!(twice, crate::admin_permissions::RevokeOutcome::NoLiveGrant);
        assert_eq!(
            grants(&setup).await,
            [
                format!("1 {} creation never unrevoked", path("GrantPermission")),
                format!("2 {} 1 expires unrevoked", path("ListPermissions")),
                format!("2 {} 1 never 1", path("ListPermissions")),
                format!("2 {} 1 never unrevoked", path("GrantPermission")),
                format!("1 {} 2 never unrevoked", path("RevokePermission")),
            ]
        );
    }

    #[tokio::test]
    async fn a_check_of_no_session_or_one_whose_password_must_change_is_neither_permitted() {
        let setup = crate::admin_sessions::tests::setup().await;
        let issued = setup.signed_in(setup.password.expose()).await.token;

        let must_change = check(&setup, &issued, "GrantPermission").await;

        assert_eq!(must_change, crate::admin_permissions::Check::MustChangePassword);
        let full = crate::admin_totp::tests::full(&setup).await;
        assert_eq!(
            check(&setup, &issued, "GrantPermission").await,
            crate::admin_permissions::Check::NoSession
        );
        assert_eq!(
            check(&setup, &full, "GrantPermission").await,
            crate::admin_permissions::Check::Permitted
        );
        setup.pass(std::time::Duration::from_secs(60));
        assert_eq!(
            check(&setup, &full, "GrantPermission").await,
            crate::admin_permissions::Check::Permitted
        );
        setup.pass(database::queries::admin_sessions::IDLE_MAX);
        assert_eq!(
            check(&setup, &full, "GrantPermission").await,
            crate::admin_permissions::Check::NoSession
        );
        assert_eq!(setup.sessions().await, ["replaced", "idle"]);
    }

    #[tokio::test]
    async fn a_grant_to_oneself_to_no_active_admin_twice_or_out_of_bounds_is_refused_unattempted() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        let attempts = setup.attempts().await;
        let now = setup.clock.lock().unwrap().to_owned();
        let at = database::queries::admin_user_permissions::Expiry::At;
        let unknown = unknown();

        let oneself = grant(&setup, &first, first.public_id, "ListPermissions", NEVER).await;
        let no_admin = grant(&setup, &first, unknown, "ListPermissions", NEVER).await;
        let now_ends = grant(&setup, &first, other.public_id, "ListPermissions", at(now)).await;
        let past_max = now
            + database::queries::admin_user_permissions::EXPIRY_MAX
            + time::Duration::microseconds(1);
        let too_far = grant(&setup, &first, other.public_id, "ListPermissions", at(past_max)).await;

        assert_eq!(oneself, crate::admin_permissions::GrantOutcome::ToOneself);
        assert_eq!(no_admin, crate::admin_permissions::GrantOutcome::NoAdmin);
        assert_eq!(
            now_ends,
            crate::admin_permissions::GrantOutcome::Expiry(
                database::queries::admin_user_permissions::NotAnExpiry::NotAfterNow
            )
        );
        assert_eq!(
            too_far,
            crate::admin_permissions::GrantOutcome::Expiry(
                database::queries::admin_user_permissions::NotAnExpiry::PastTheMax
            )
        );
        assert_eq!(setup.attempts().await, attempts);
        let wrong = || signed("not the password", crate::admin_totp::Offered::Nothing);
        let mut wrongly = Vec::new();
        for (to, expiry) in [(first.public_id, NEVER), (unknown, NEVER), (other.public_id, at(now))]
        {
            let grant = crate::admin_permissions::Grant {
                admin: to,
                permission: permission("ListPermissions"),
                expiry,
            };
            wrongly.push(grant_with(&setup, &first, wrong(), grant).await);
        }
        let wrong_password = crate::admin_permissions::GrantOutcome::Refused(
            crate::admin_permissions::Refused::StepUp(
                crate::admin_step_up::Refused::WrongCredentials,
            ),
        );
        assert_eq!(wrongly, [wrong_password; 3]);
        let mut attempts = attempts;
        attempts.extend(std::iter::repeat_n(
            "grant_permission wrong_password 203.0.113.7".to_owned(),
            3,
        ));
        assert_eq!(setup.attempts().await, attempts);
        let at_max = now + database::queries::admin_user_permissions::EXPIRY_MAX;
        let granted = grant(&setup, &first, other.public_id, "ListPermissions", at(at_max)).await;
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
        let twice = grant(&setup, &first, other.public_id, "ListPermissions", NEVER).await;
        assert_eq!(twice, crate::admin_permissions::GrantOutcome::AlreadyGranted);
        let mut more = attempts.clone();
        more.push("grant_permission succeeded 203.0.113.7".to_owned());
        assert_eq!(setup.attempts().await, more);
        let indexes = blind_index::testing::indexes();
        let email = crate::admins::Email::try_from(OTHER.to_owned()).unwrap();
        let deactivated = crate::admin_sessions::deactivate(&setup.database, &indexes, &email);
        assert!(matches!(
            deactivated.await.unwrap(),
            crate::admin_sessions::DeactivateOutcome::Deactivated
        ));
        let to_deactivated =
            grant(&setup, &first, other.public_id, "RevokePermission", NEVER).await;
        assert_eq!(to_deactivated, crate::admin_permissions::GrantOutcome::NoAdmin);
        assert_eq!(grants(&setup).await.len(), 2);
    }

    #[tokio::test]
    async fn granting_and_revoking_take_a_fresh_sign_in_whose_failures_lock_the_admin_out() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        let granted = grant(&setup, &first, other.public_id, "GrantPermission", NEVER).await;
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
        let for_revoking = grant(&setup, &other, first.public_id, "RevokePermission", NEVER).await;
        assert_eq!(for_revoking, crate::admin_permissions::GrantOutcome::Granted);
        let before = setup.attempts().await;
        let wrong = || signed("not the password", crate::admin_totp::Offered::Nothing);
        let list = crate::admin_permissions::Grant {
            admin: other.public_id,
            permission: permission("ListPermissions"),
            expiry: NEVER,
        };

        let mut refused = Vec::new();
        for _ in 0..3 {
            refused.push(grant_with(&setup, &first, wrong(), list).await);
        }
        for _ in 0..2 {
            let revoked =
                revoke_with(&setup, &first, "not the password", other.public_id, "GrantPermission");
            refused.push(match revoked.await {
                crate::admin_permissions::RevokeOutcome::Refused(refused) => {
                    crate::admin_permissions::GrantOutcome::Refused(refused)
                },
                outcome => panic!("{outcome:?}"),
            });
        }
        let locked_out = grant(&setup, &first, other.public_id, "ListPermissions", NEVER).await;

        let wrong_password = crate::admin_permissions::GrantOutcome::Refused(
            crate::admin_permissions::Refused::StepUp(
                crate::admin_step_up::Refused::WrongCredentials,
            ),
        );
        assert_eq!(refused, [wrong_password; 5]);
        assert_eq!(
            locked_out,
            crate::admin_permissions::GrantOutcome::Refused(
                crate::admin_permissions::Refused::StepUp(crate::admin_step_up::Refused::LockedOut,)
            )
        );
        let mut expected = before.clone();
        expected.extend(std::iter::repeat_n(
            "grant_permission wrong_password 203.0.113.7".to_owned(),
            3,
        ));
        expected.extend(std::iter::repeat_n(
            "revoke_permission wrong_password 203.0.113.7".to_owned(),
            2,
        ));
        assert_eq!(setup.attempts().await, expected);
        assert_eq!(grants(&setup).await.len(), 3);
        setup.pass(std::time::Duration::from_secs(60));
        let granted = grant(&setup, &first, other.public_id, "ListPermissions", NEVER).await;
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
    }

    #[tokio::test]
    async fn with_totp_on_a_grant_takes_its_code_and_spends_it() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        let (secret, _) = crate::admin_totp::tests::turned_on(&setup, &first.token).await;
        let grant = crate::admin_permissions::Grant {
            admin: other.public_id,
            permission: permission("ListPermissions"),
            expiry: NEVER,
        };
        let new = crate::admin_sessions::tests::NEW;
        let step = crate::admin_totp::tests::now_step(&setup);
        let code = || crate::admin_totp::Offered::Totp(totp::testing::code(&secret, step));

        let missing =
            grant_with(&setup, &first, signed(new, crate::admin_totp::Offered::Nothing), grant);
        let missing = missing.await;
        let granted = grant_with(&setup, &first, signed(new, code()), grant).await;
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let relying_party = crate::admin_step_up::tests::relying_party();
        let keys = crate::admin_step_up::Keys {
            hasher: &setup.hasher,
            cipher: &cipher,
            indexes: &indexes,
            relying_party: &relying_party,
        };
        let revoke = crate::admin_permissions::Revoke {
            admin: other.public_id,
            permission: permission("ListPermissions"),
        };
        let revoked = crate::admin_permissions::revoke(
            &setup.database,
            &keys,
            &first.token,
            crate::admin_step_up::Proof::Password(signed(new, code())),
            revoke,
        )
        .await;

        assert_eq!(
            missing,
            crate::admin_permissions::GrantOutcome::Refused(
                crate::admin_permissions::Refused::StepUp(
                    crate::admin_step_up::Refused::WrongCredentials,
                )
            )
        );
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
        assert_eq!(
            revoked.unwrap(),
            crate::admin_permissions::RevokeOutcome::Refused(
                crate::admin_permissions::Refused::Forbidden
            )
        );
        let attempts = setup.attempts().await;
        assert_eq!(
            attempts[attempts.len() - 2..],
            [
                "grant_permission missing_second_factor 203.0.113.7",
                "grant_permission succeeded 203.0.113.7",
            ]
        );
    }

    #[tokio::test]
    async fn a_passkey_steps_up_to_grant_and_to_revoke_and_the_password_alone_then_doesn_t() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        let granted = grant(&setup, &first, other.public_id, "GrantPermission", NEVER).await;
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
        let for_revoking = grant(&setup, &other, first.public_id, "RevokePermission", NEVER).await;
        assert_eq!(for_revoking, crate::admin_permissions::GrantOutcome::Granted);
        let passkeys = crate::admin_passkeys::tests::first_passkey;
        let mut laptop = passkeys(&setup, &first.token, "Laptop").await;
        let new = crate::admin_sessions::tests::NEW;

        let alone = grant(&setup, &first, other.public_id, "ListPermissions", NEVER).await;
        let proof = crate::admin_passkeys::tests::by_passkey(&setup, &first.token, &mut laptop);
        let list = crate::admin_permissions::Grant {
            admin: other.public_id,
            permission: permission("ListPermissions"),
            expiry: NEVER,
        };
        let granted = grant_by(&setup, &first, proof.await, list).await;
        let alone_revoking =
            revoke_with(&setup, &first, new, other.public_id, "ListPermissions").await;
        let proof = crate::admin_passkeys::tests::by_passkey(&setup, &first.token, &mut laptop);
        let revoked =
            revoke_by(&setup, &first, proof.await, other.public_id, "ListPermissions").await;

        let wrong = crate::admin_permissions::Refused::StepUp(
            crate::admin_step_up::Refused::WrongCredentials,
        );
        assert_eq!(alone, crate::admin_permissions::GrantOutcome::Refused(wrong));
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
        assert_eq!(alone_revoking, crate::admin_permissions::RevokeOutcome::Refused(wrong));
        assert_eq!(revoked, crate::admin_permissions::RevokeOutcome::Revoked);
        let attempts = setup.attempts().await;
        assert_eq!(
            attempts[attempts.len() - 4..],
            [
                "grant_permission missing_second_factor 203.0.113.7",
                "grant_permission succeeded 203.0.113.7",
                "revoke_permission missing_second_factor 203.0.113.7",
                "revoke_permission succeeded 203.0.113.7",
            ]
        );
        let grants = grants(&setup).await;
        assert_eq!(grants.last().unwrap(), &format!("2 {} 1 never 1", path("ListPermissions")));
    }

    #[tokio::test]
    async fn an_admin_who_holds_no_grant_of_it_is_refused_in_the_write_and_records_no_attempt() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        let before = setup.attempts().await;

        let granted = grant(&setup, &other, first.public_id, "ListPermissions", NEVER).await;
        let new = crate::admin_sessions::tests::NEW;
        let revoked = revoke_with(&setup, &first, new, first.public_id, "GrantPermission").await;

        let forbidden = crate::admin_permissions::Refused::Forbidden;
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Refused(forbidden));
        assert_eq!(revoked, crate::admin_permissions::RevokeOutcome::Refused(forbidden));
        assert_eq!(setup.attempts().await, before);
        assert_eq!(grants(&setup).await.len(), 1);
    }

    #[tokio::test]
    async fn a_grant_a_revoke_and_a_list_of_no_admin_are_refused_as_no_admin() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        let granted = grant(&setup, &first, other.public_id, "GrantPermission", NEVER).await;
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
        let for_revoking = grant(&setup, &other, first.public_id, "RevokePermission", NEVER).await;
        assert_eq!(for_revoking, crate::admin_permissions::GrantOutcome::Granted);
        let for_listing = grant(&setup, &first, other.public_id, "ListPermissions", NEVER).await;
        assert_eq!(for_listing, crate::admin_permissions::GrantOutcome::Granted);
        let unknown = unknown();
        let new = crate::admin_sessions::tests::NEW;

        let revoked = revoke_with(&setup, &first, new, unknown, "GrantPermission").await;
        let listed = crate::admin_permissions::list(&setup.database, &other.token, unknown, None);

        assert_eq!(revoked, crate::admin_permissions::RevokeOutcome::NoAdmin);
        assert_eq!(listed.await.unwrap(), crate::admin_permissions::ListOutcome::NoAdmin);
        made(&setup, THIRD).await;
        let third = signed_in(&setup, THIRD).await;
        let listing = grant(&setup, &first, third.public_id, "ListPermissions", NEVER).await;
        assert_eq!(listing, crate::admin_permissions::GrantOutcome::Granted);
        let indexes = blind_index::testing::indexes();
        let email = crate::admins::Email::try_from(THIRD.to_owned()).unwrap();
        let deactivated = crate::admin_sessions::deactivate(&setup.database, &indexes, &email);
        assert!(matches!(
            deactivated.await.unwrap(),
            crate::admin_sessions::DeactivateOutcome::Deactivated
        ));
        let attempts = setup.attempts().await;
        let of_deactivated =
            revoke_with(&setup, &first, new, third.public_id, "ListPermissions").await;
        assert_eq!(of_deactivated, crate::admin_permissions::RevokeOutcome::NoAdmin);
        assert_eq!(setup.attempts().await, attempts);
        let unrevoked = format!("3 {} 1 never unrevoked", path("ListPermissions"));
        assert!(grants(&setup).await.contains(&unrevoked));
    }

    #[tokio::test]
    async fn a_list_without_a_session_a_changed_password_or_the_grant_is_refused() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let signed_out = other(&setup, OTHER).await;
        let to = signed_out.public_id;
        let for_listing = grant(&setup, &first, to, "ListPermissions", NEVER).await;
        assert_eq!(for_listing, crate::admin_permissions::GrantOutcome::Granted);
        let out = crate::admin_sessions::sign_out(&setup.database, &signed_out.token);
        assert_eq!(out.await.unwrap(), crate::admin_sessions::SignOutOutcome::SignedOut);
        let issued = issued(&setup, THIRD).await;
        assert!(issued.signed_in.password_must_change);

        let mut outcomes = Vec::new();
        for by in [&first.token, &signed_out.token, &issued.signed_in.token] {
            let listed = crate::admin_permissions::list(&setup.database, by, first.public_id, None);
            outcomes.push(listed.await.unwrap());
        }

        let refused = [
            crate::admin_permissions::ListOutcome::Forbidden,
            crate::admin_permissions::ListOutcome::NoSession,
            crate::admin_permissions::ListOutcome::MustChangePassword,
        ];
        assert_eq!(outcomes, refused);
    }

    #[tokio::test]
    async fn a_list_names_who_granted_and_revoked_each_grant_a_page_at_a_time() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        let granted = grant(&setup, &first, other.public_id, "GrantPermission", NEVER).await;
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
        let for_revoking = grant(&setup, &other, first.public_id, "RevokePermission", NEVER).await;
        assert_eq!(for_revoking, crate::admin_permissions::GrantOutcome::Granted);
        let new = crate::admin_sessions::tests::NEW;
        let revoked = revoke_with(&setup, &first, new, other.public_id, "GrantPermission").await;
        assert_eq!(revoked, crate::admin_permissions::RevokeOutcome::Revoked);
        let reader = crate::admin_permissions::tests::other(&setup, READER).await;
        let for_listing = grant(&setup, &first, reader.public_id, "ListPermissions", NEVER).await;
        assert_eq!(for_listing, crate::admin_permissions::GrantOutcome::Granted);
        let granted_and_revoked = "DO $$
            BEGIN
              INSERT INTO admin_user_auth_attempts
                (admin_user_id, kind, method, outcome, client_address, at)
              VALUES (1, 'grant_permission', 'password', 'succeeded', '203.0.113.7', now()),
                (1, 'revoke_permission', 'password', 'succeeded', '203.0.113.7', now());
              FOR n IN 1..100 LOOP
                INSERT INTO admin_user_permissions
                  (admin_user_id, method, granted_at, granted_by_admin_user_id)
                VALUES (2, '/scaffold.admin.v1.AdminService/ListPermissions', now(), 1);
                UPDATE admin_user_permissions SET revoked_at = now(), revoked_by_admin_user_id = 1
                WHERE admin_user_id = 2 AND revoked_at IS NULL;
              END LOOP;
            END
            $$";
        setup.client.batch_execute(granted_and_revoked).await.unwrap();

        let token = &reader.token;
        let listed = crate::admin_permissions::list(&setup.database, token, other.public_id, None);
        let crate::admin_permissions::ListOutcome::Listed(page) = listed.await.unwrap() else {
            panic!("no admin");
        };

        let rows = usize::from(database::queries::admin_user_permissions::PAGE_ROWS.get());
        assert_eq!(page.grants.len(), rows);
        let crate::admin_permissions::Listed {
            permission: listed,
            granted_at,
            granter,
            revocation,
        } = &page.grants[0];
        assert_eq!(*listed, crate::admin_permissions::Permission::GRANT);
        assert_eq!(
            *granter,
            database::queries::admin_user_permissions::Granter::Admin {
                by: first.public_id,
                expiry: NEVER
            }
        );
        let Some(revocation) = revocation else {
            panic!("the first grant is revoked");
        };
        assert_eq!(revocation.by, first.public_id);
        assert!(revocation.at >= *granted_at);
        let after = page.next_after;
        let rest = crate::admin_permissions::list(&setup.database, token, other.public_id, after);
        let crate::admin_permissions::ListOutcome::Listed(rest) = rest.await.unwrap() else {
            panic!("no admin");
        };
        assert_eq!(rest.next_after, None);
        assert_eq!(rest.grants.len(), 1);
        assert!(rest.grants.iter().all(|grant| grant.permission == permission("ListPermissions")));
        let first_listed =
            crate::admin_permissions::list(&setup.database, token, first.public_id, None);
        let crate::admin_permissions::ListOutcome::Listed(first_page) = first_listed.await.unwrap()
        else {
            panic!("no admin");
        };
        let by: Vec<_> = first_page.grants.iter().map(|grant| grant.granter).collect();
        assert_eq!(
            by,
            [
                database::queries::admin_user_permissions::Granter::AtCreation,
                database::queries::admin_user_permissions::Granter::Admin {
                    by: other.public_id,
                    expiry: NEVER
                },
            ]
        );
        assert_eq!(first_page.next_after, None);
    }

    pub(crate) fn pod(setup: &crate::admin_sessions::tests::Setup) -> database::Pool {
        let clock = std::sync::Arc::clone(&setup.clock);
        database::testing::pool_with_clock(
            setup.test_database.url(),
            std::num::NonZeroU16::MIN,
            database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap(),
            std::sync::Arc::new(move || *clock.lock().unwrap()),
        )
        .unwrap()
    }

    async fn fresh(
        setup: &crate::admin_sessions::tests::Setup,
        signed: &Signed,
    ) -> crate::admin_step_up::Fresh {
        crate::admin_step_up::tests::fresh_with(
            &setup.database,
            &signed.token,
            crate::admin_totp::Offered::Nothing,
        )
        .await
    }

    #[tokio::test]
    async fn two_grants_of_one_rpc_to_one_admin_at_once_on_two_pods_make_one_live_grant() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        let pods = [pod(&setup), pod(&setup)];
        let digest = first.token.digest();

        for name in ["ListPermissions", "RevokePermission", "GrantPermission"] {
            let fresh = fresh(&setup, &first).await;
            let grant = crate::admin_permissions::Grant {
                admin: other.public_id,
                permission: permission(name),
                expiry: NEVER,
            };
            let on = async |pod: &database::Pool| {
                pod.write(async |connection| {
                    crate::admin_permissions::record_grant(connection, &digest, &fresh, grant).await
                })
                .await
                .unwrap()
            };

            let (one, two) = tokio::join!(on(&pods[0]), on(&pods[1]));

            let mut outcomes = [one, two];
            outcomes
                .sort_by_key(|outcome| *outcome != crate::admin_permissions::GrantOutcome::Granted);
            assert_eq!(
                outcomes,
                [
                    crate::admin_permissions::GrantOutcome::Granted,
                    crate::admin_permissions::GrantOutcome::AlreadyGranted,
                ],
                "{name}"
            );
            let live = format!("2 {} 1 never unrevoked", path(name));
            let held = grants(&setup).await.into_iter().filter(|grant| *grant == live).count();
            assert_eq!(held, 1, "{name}");
        }
    }

    #[tokio::test]
    async fn two_revokes_of_one_grant_at_once_on_two_pods_revoke_it_once() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        let granted = grant(&setup, &first, other.public_id, "GrantPermission", NEVER).await;
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
        let for_revoking = grant(&setup, &other, first.public_id, "RevokePermission", NEVER).await;
        assert_eq!(for_revoking, crate::admin_permissions::GrantOutcome::Granted);
        let listed = grant(&setup, &first, other.public_id, "ListPermissions", NEVER).await;
        assert_eq!(listed, crate::admin_permissions::GrantOutcome::Granted);
        let pods = [pod(&setup), pod(&setup)];
        let digest = first.token.digest();
        let fresh = fresh(&setup, &first).await;
        let revoke = crate::admin_permissions::Revoke {
            admin: other.public_id,
            permission: permission("ListPermissions"),
        };
        let on = async |pod: &database::Pool| {
            pod.write(async |connection| {
                crate::admin_permissions::record_revoke(connection, &digest, &fresh, revoke).await
            })
            .await
            .unwrap()
        };

        let (one, two) = tokio::join!(on(&pods[0]), on(&pods[1]));

        let mut outcomes = [one, two];
        outcomes
            .sort_by_key(|outcome| *outcome != crate::admin_permissions::RevokeOutcome::Revoked);
        assert_eq!(
            outcomes,
            [
                crate::admin_permissions::RevokeOutcome::Revoked,
                crate::admin_permissions::RevokeOutcome::NoLiveGrant,
            ]
        );
        let revoked = format!("2 {} 1 never 1", path("ListPermissions"));
        assert_eq!(grants(&setup).await.into_iter().filter(|grant| *grant == revoked).count(), 1);
    }

    #[tokio::test]
    async fn a_revoke_of_an_admin_s_grant_permission_and_its_grant_at_once_on_two_pods_agree() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        made(&setup, THIRD).await;
        let third = signed_in(&setup, THIRD).await;
        let pods = [pod(&setup), pod(&setup)];
        let (first_digest, other_digest) = (first.token.digest(), other.token.digest());

        for (round, name) in
            ["ListPermissions", "RevokePermission", "GrantPermission"].iter().enumerate()
        {
            let for_granting =
                grant(&setup, &first, other.public_id, "GrantPermission", NEVER).await;
            assert_eq!(for_granting, crate::admin_permissions::GrantOutcome::Granted);
            if round == 0 {
                let for_revoking =
                    grant(&setup, &other, first.public_id, "RevokePermission", NEVER).await;
                assert_eq!(for_revoking, crate::admin_permissions::GrantOutcome::Granted);
            }
            let (revoking, granting) = (fresh(&setup, &first).await, fresh(&setup, &other).await);
            let revoke = crate::admin_permissions::Revoke {
                admin: other.public_id,
                permission: crate::admin_permissions::Permission::GRANT,
            };
            let grant = crate::admin_permissions::Grant {
                admin: third.public_id,
                permission: permission(name),
                expiry: NEVER,
            };

            let (revoked, by_the_revoked) = tokio::join!(
                pods[0].write(async |connection| {
                    crate::admin_permissions::record_revoke(
                        connection,
                        &first_digest,
                        &revoking,
                        revoke,
                    )
                    .await
                }),
                pods[1].write(async |connection| {
                    crate::admin_permissions::record_grant(
                        connection,
                        &other_digest,
                        &granting,
                        grant,
                    )
                    .await
                }),
            );

            assert_eq!(revoked.unwrap(), crate::admin_permissions::RevokeOutcome::Revoked);
            let by_the_revoked = by_the_revoked.unwrap();
            let forbidden = crate::admin_permissions::GrantOutcome::Refused(
                crate::admin_permissions::Refused::Forbidden,
            );
            assert!(
                [crate::admin_permissions::GrantOutcome::Granted, forbidden]
                    .contains(&by_the_revoked),
                "{name}: {by_the_revoked:?}"
            );
            let made = format!("3 {} 2 never unrevoked", path(name));
            let made = grants(&setup).await.into_iter().filter(|grant| *grant == made).count();
            let expected =
                usize::from(by_the_revoked == crate::admin_permissions::GrantOutcome::Granted);
            assert_eq!(made, expected, "{name}");
            let check = check(&setup, &other.token, "GrantPermission").await;
            assert_eq!(check, crate::admin_permissions::Check::Forbidden, "{name}");
        }
    }

    #[tokio::test]
    async fn two_admins_made_at_once_with_no_holder_on_two_pods_grant_grant_permission_once() {
        let test_database = database::testing::test_database().await;
        let pod = || {
            database::testing::pool(
                test_database.url(),
                std::num::NonZeroU16::MIN,
                database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap(),
            )
            .unwrap()
        };
        let pods = [pod(), pod()];
        let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let host =
            database::queries::admin_users::Host::try_from("scaffold-7d9f8b6c4-x2k8q".to_owned())
                .unwrap();
        let mut prepared = Vec::new();
        for (pod, email) in pods.iter().zip([OTHER, THIRD]) {
            let email = crate::admins::Email::try_from(email.to_owned()).unwrap();
            let made = crate::admins::prepare(pod, &hasher, &cipher, &indexes, &email);
            let crate::admins::PrepareOutcome::Prepared(made) = made.await.unwrap() else {
                panic!("the email is taken");
            };
            prepared.push(made);
        }
        let [one, two] = <[_; 2]>::try_from(prepared).ok().unwrap();

        let (one, two) = tokio::join!(
            crate::admins::create(&pods[0], one, &host),
            crate::admins::create(&pods[1], two, &host),
        );

        let may_grant = [one, two].map(|created| match created.unwrap() {
            crate::admins::CreateOutcome::Created(created) => created.may_grant,
            crate::admins::CreateOutcome::EmailTaken => panic!("the email is taken"),
        });
        assert_eq!(may_grant.iter().filter(|may_grant| **may_grant).count(), 1, "{may_grant:?}");
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let count = "SELECT count(*) FROM admin_user_permissions";
        let count: i64 = client.query_one(count, &[]).await.unwrap().get(0);
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn the_store_takes_a_grant_s_method_exactly_when_its_rpc_is_permissioned() {
        let setup = crate::admin_sessions::tests::setup().await;
        let client = &setup.client;
        let take = |path: String| async move {
            let cast = "SELECT $1::text::admin_permission_method";
            client.query_one(cast, &[&path]).await.map(|_| ()).map_err(|error| {
                error.as_db_error().and_then(|error| error.constraint()).map(str::to_owned)
            })
        };
        let refused = Err(Some("admin_permission_method_of_a_permissioned_rpc".to_owned()));

        for rpc in crate::admin_permissions::Rpc::ALL {
            let taken = take(path(rpc.name())).await;
            match crate::admin_permissions::Permission::from_rpc(rpc) {
                Some(_) => assert_eq!(taken, Ok(()), "{}", rpc.name()),
                None => assert_eq!(taken, refused, "{}", rpc.name()),
            }
        }
        assert_eq!(take(path("Nothing")).await, refused);
    }

    #[tokio::test]
    async fn a_grant_made_before_a_clock_stepped_back_is_already_granted_and_not_yet_live() {
        let setup = crate::admin_sessions::tests::setup().await;
        let first = first(&setup).await;
        let other = other(&setup, OTHER).await;
        setup.pass(std::time::Duration::from_secs(1));
        let granted = grant(&setup, &first, other.public_id, "ListPermissions", NEVER).await;
        assert_eq!(granted, crate::admin_permissions::GrantOutcome::Granted);
        let before = grants(&setup).await;
        *setup.clock.lock().unwrap() -= std::time::Duration::from_millis(1);

        let twice = grant(&setup, &first, other.public_id, "ListPermissions", NEVER).await;
        let early = check(&setup, &other.token, "ListPermissions").await;

        assert_eq!(twice, crate::admin_permissions::GrantOutcome::AlreadyGranted);
        assert_eq!(early, crate::admin_permissions::Check::Forbidden);
        assert_eq!(grants(&setup).await, before);
        setup.pass(std::time::Duration::from_secs(1));
        let later = check(&setup, &other.token, "ListPermissions").await;
        assert_eq!(later, crate::admin_permissions::Check::Permitted);
    }

    #[tokio::test]
    async fn the_store_refuses_a_grant_to_oneself_or_of_another_method_with_no_granter() {
        let setup = crate::admin_sessions::tests::setup().await;
        let client = &setup.client;
        let insert = |granted_by: Option<i32>, name: &str| {
            let method = path(name);
            async move {
                let insert = "INSERT INTO admin_user_permissions
                                (admin_user_id, method, granted_at, granted_by_admin_user_id)
                              VALUES (1, $1::text, now(), $2)";
                client.execute(insert, &[&method, &granted_by]).await
            }
        };

        let to_oneself = insert(Some(1), "ListPermissions").await.unwrap_err();
        let no_granter = insert(None, "ListPermissions").await.unwrap_err();

        let constraint = |error: &tokio_postgres::Error| {
            error.as_db_error().and_then(|error| error.constraint()).map(str::to_owned)
        };
        assert_eq!(
            constraint(&to_oneself).as_deref(),
            Some("admin_user_permissions_not_granted_to_oneself")
        );
        assert_eq!(
            constraint(&no_granter).as_deref(),
            Some("admin_user_permissions_granted_by_an_admin_or_at_creation")
        );
    }
}
