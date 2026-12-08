pub(crate) trait Kept: prost::Message + crate::grpc::admin::Called + Sized {
    fn kept(&self) -> Self;
}

fn blank<T>(_: &T) -> String {
    String::new()
}

fn kept_proof(proof: &crate::proto::admin::StepUpProof) -> crate::proto::admin::StepUpProof {
    let crate::proto::admin::StepUpProof { by } = proof;
    let by = by.as_ref().map(|by| match by {
        crate::proto::admin::step_up_proof::By::Password(proof) => {
            let crate::proto::admin::PasswordProof { password, second_factor } = proof;
            let second_factor = second_factor.as_ref().map(|given| match given {
                crate::proto::admin::password_proof::SecondFactor::TotpCode(code) => {
                    crate::proto::admin::password_proof::SecondFactor::TotpCode(blank(code))
                },
                crate::proto::admin::password_proof::SecondFactor::RecoveryCode(code) => {
                    crate::proto::admin::password_proof::SecondFactor::RecoveryCode(blank(code))
                },
                crate::proto::admin::password_proof::SecondFactor::None(()) => {
                    crate::proto::admin::password_proof::SecondFactor::None(())
                },
            });
            crate::proto::admin::step_up_proof::By::Password(crate::proto::admin::PasswordProof {
                password: blank(password),
                second_factor,
            })
        },
        crate::proto::admin::step_up_proof::By::Passkey(passkey) => {
            crate::proto::admin::step_up_proof::By::Passkey(passkey.clone())
        },
    });
    crate::proto::admin::StepUpProof { by }
}

impl Kept for crate::proto::admin::SignInRequest {
    fn kept(&self) -> Self {
        let Self { email, password, second_factor } = self;
        let second_factor = second_factor.as_ref().map(|given| match given {
            crate::proto::admin::sign_in_request::SecondFactor::TotpCode(code) => {
                crate::proto::admin::sign_in_request::SecondFactor::TotpCode(blank(code))
            },
            crate::proto::admin::sign_in_request::SecondFactor::RecoveryCode(code) => {
                crate::proto::admin::sign_in_request::SecondFactor::RecoveryCode(blank(code))
            },
            crate::proto::admin::sign_in_request::SecondFactor::None(()) => {
                crate::proto::admin::sign_in_request::SecondFactor::None(())
            },
        });
        Self { email: email.clone(), password: blank(password), second_factor }
    }
}

impl Kept for crate::proto::admin::SignOutRequest {
    fn kept(&self) -> Self {
        let Self {} = self;
        Self {}
    }
}

impl Kept for crate::proto::admin::ChangePasswordRequest {
    fn kept(&self) -> Self {
        let Self { current_password, new_password, second_factor } = self;
        let second_factor = second_factor.as_ref().map(|given| match given {
            crate::proto::admin::change_password_request::SecondFactor::TotpCode(code) => {
                crate::proto::admin::change_password_request::SecondFactor::TotpCode(blank(code))
            },
            crate::proto::admin::change_password_request::SecondFactor::RecoveryCode(code) => {
                crate::proto::admin::change_password_request::SecondFactor::RecoveryCode(blank(
                    code,
                ))
            },
            crate::proto::admin::change_password_request::SecondFactor::None(()) => {
                crate::proto::admin::change_password_request::SecondFactor::None(())
            },
        });
        Self {
            current_password: blank(current_password),
            new_password: blank(new_password),
            second_factor,
        }
    }
}

impl Kept for crate::proto::admin::WhoAmIRequest {
    fn kept(&self) -> Self {
        let Self {} = self;
        Self {}
    }
}

impl Kept for crate::proto::admin::EnrolTotpRequest {
    fn kept(&self) -> Self {
        let Self {} = self;
        Self {}
    }
}

impl Kept for crate::proto::admin::ConfirmTotpRequest {
    fn kept(&self) -> Self {
        let Self { password, totp_code } = self;
        Self { password: blank(password), totp_code: blank(totp_code) }
    }
}

impl Kept for crate::proto::admin::RemoveTotpRequest {
    fn kept(&self) -> Self {
        let Self { proof } = self;
        Self { proof: proof.as_ref().map(kept_proof) }
    }
}

impl Kept for crate::proto::admin::GrantPermissionRequest {
    fn kept(&self) -> Self {
        let Self { public_id, method, expiry, proof } = self;
        let proof = proof.as_ref().map(kept_proof);
        Self { public_id: public_id.clone(), method: method.clone(), expiry: *expiry, proof }
    }
}

impl Kept for crate::proto::admin::RevokePermissionRequest {
    fn kept(&self) -> Self {
        let Self { public_id, method, proof } = self;
        let proof = proof.as_ref().map(kept_proof);
        Self { public_id: public_id.clone(), method: method.clone(), proof }
    }
}

impl Kept for crate::proto::admin::ListPermissionsRequest {
    fn kept(&self) -> Self {
        let Self { public_id, after } = self;
        Self { public_id: public_id.clone(), after: *after }
    }
}

impl Kept for crate::proto::admin::SetCronEnabledRequest {
    fn kept(&self) -> Self {
        let Self { key, switch } = self;
        Self { key: key.clone(), switch: *switch }
    }
}

impl Kept for crate::proto::admin::ListCronsRequest {
    fn kept(&self) -> Self {
        let Self {} = self;
        Self {}
    }
}

impl Kept for crate::proto::admin::BeginAddPasskeyRequest {
    fn kept(&self) -> Self {
        let Self {} = self;
        Self {}
    }
}

impl Kept for crate::proto::admin::FinishAddPasskeyRequest {
    fn kept(&self) -> Self {
        let Self { name, challenge, client_data_json, attestation_object, proof } = self;
        let proof = proof.as_ref().map(kept_proof);
        Self {
            name: name.clone(),
            challenge: challenge.clone(),
            client_data_json: client_data_json.clone(),
            attestation_object: attestation_object.clone(),
            proof,
        }
    }
}

impl Kept for crate::proto::admin::ListPasskeysRequest {
    fn kept(&self) -> Self {
        let Self {} = self;
        Self {}
    }
}

impl Kept for crate::proto::admin::RemovePasskeyRequest {
    fn kept(&self) -> Self {
        let Self { credential_id, proof } = self;
        let proof = proof.as_ref().map(kept_proof);
        Self { credential_id: credential_id.clone(), proof }
    }
}

impl Kept for crate::proto::admin::BeginPasskeySignInRequest {
    fn kept(&self) -> Self {
        let Self {} = self;
        Self {}
    }
}

impl Kept for crate::proto::admin::FinishPasskeySignInRequest {
    fn kept(&self) -> Self {
        let Self { assertion } = self;
        Self { assertion: assertion.clone() }
    }
}

impl Kept for crate::proto::admin::BeginPasskeyStepUpRequest {
    fn kept(&self) -> Self {
        let Self {} = self;
        Self {}
    }
}

#[cfg(test)]
mod tests {
    use crate::grpc::admin::kept::Kept as _;
    use prost::Message as _;

    const SECRETS: [&str; 5] =
        ["hunter2!", "correct horse battery staple", "123456", "ABCD-EFGH-IJKL-MNOP", "654321"];

    fn holds_no_secret(name: &str, kept: &[u8]) {
        for secret in SECRETS {
            let found = kept.windows(secret.len()).any(|window| window == secret.as_bytes());
            assert!(!found, "{name}: {secret} in {kept:?}");
        }
    }

    #[test]
    fn a_kept_passkey_sign_in_or_step_up_holds_its_assertion_whole() {
        let assertion = crate::proto::admin::PasskeyAssertion {
            challenge: vec![7; 32],
            credential_id: vec![9; 16],
            client_data_json: b"{\"type\":\"webauthn.get\"}".to_vec(),
            authenticator_data: vec![1; 37],
            signature: vec![2; 70],
            user_handle: Some(vec![3; 16]),
        };
        let proof = Some(crate::proto::admin::StepUpProof {
            by: Some(crate::proto::admin::step_up_proof::By::Passkey(assertion.clone())),
        });
        let begin = crate::proto::admin::BeginPasskeySignInRequest {};
        assert!(begin.kept() == begin, "a sign-in's begin asks nothing");
        let finish = crate::proto::admin::FinishPasskeySignInRequest { assertion: Some(assertion) };
        assert!(finish.kept() == finish, "a finish keeps its assertion");
        let step_up = crate::proto::admin::BeginPasskeyStepUpRequest {};
        assert!(step_up.kept() == step_up, "a step-up's begin asks nothing");
        let remove_totp = crate::proto::admin::RemoveTotpRequest { proof: proof.clone() };
        assert!(remove_totp.kept() == remove_totp, "RemoveTotp keeps the assertion");
        let grant = crate::proto::admin::GrantPermissionRequest {
            public_id: "01900000-0000-7000-8000-000000000000".to_owned(),
            method: "/scaffold.admin.v1.AdminService/ListPermissions".to_owned(),
            expiry: None,
            proof: proof.clone(),
        };
        assert!(grant.kept() == grant, "GrantPermission keeps the assertion");
        let revoke = crate::proto::admin::RevokePermissionRequest {
            public_id: "01900000-0000-7000-8000-000000000000".to_owned(),
            method: "/scaffold.admin.v1.AdminService/ListPermissions".to_owned(),
            proof: proof.clone(),
        };
        assert!(revoke.kept() == revoke, "RevokePermission keeps the assertion");
        let add = crate::proto::admin::FinishAddPasskeyRequest {
            name: "Phone".to_owned(),
            challenge: vec![8; 32],
            client_data_json: b"{\"type\":\"webauthn.create\"}".to_vec(),
            attestation_object: vec![0xa3],
            proof: proof.clone(),
        };
        assert!(add.kept() == add, "FinishAddPasskey keeps the assertion");
        let remove =
            crate::proto::admin::RemovePasskeyRequest { credential_id: vec![9; 16], proof };
        assert!(remove.kept() == remove, "RemovePasskey keeps the assertion");
    }

    #[test]
    fn a_kept_sign_in_holds_its_email_and_which_factor_was_given_and_no_secret() {
        for (second_factor, kept_factor) in [
            (None, None),
            (
                Some(crate::proto::admin::sign_in_request::SecondFactor::None(())),
                Some(crate::proto::admin::sign_in_request::SecondFactor::None(())),
            ),
            (
                Some(crate::proto::admin::sign_in_request::SecondFactor::TotpCode(
                    "123456".to_owned(),
                )),
                Some(crate::proto::admin::sign_in_request::SecondFactor::TotpCode(String::new())),
            ),
            (
                Some(crate::proto::admin::sign_in_request::SecondFactor::RecoveryCode(
                    "ABCD-EFGH-IJKL-MNOP".to_owned(),
                )),
                Some(crate::proto::admin::sign_in_request::SecondFactor::RecoveryCode(
                    String::new(),
                )),
            ),
        ] {
            let request = crate::proto::admin::SignInRequest {
                email: "admin@example.com".to_owned(),
                password: "hunter2!".to_owned(),
                second_factor,
            };

            let kept = request.kept();

            let expected = crate::proto::admin::SignInRequest {
                email: "admin@example.com".to_owned(),
                password: String::new(),
                second_factor: kept_factor,
            };
            assert!(kept == expected, "the kept request is the one expected");
            holds_no_secret("SignIn", &kept.encode_to_vec());
        }
    }

    #[test]
    fn a_kept_password_change_holds_which_factor_was_given_and_no_password_or_code() {
        for (second_factor, kept_factor) in [
            (None, None),
            (
                Some(crate::proto::admin::change_password_request::SecondFactor::None(())),
                Some(crate::proto::admin::change_password_request::SecondFactor::None(())),
            ),
            (
                Some(crate::proto::admin::change_password_request::SecondFactor::TotpCode(
                    "123456".to_owned(),
                )),
                Some(crate::proto::admin::change_password_request::SecondFactor::TotpCode(
                    String::new(),
                )),
            ),
            (
                Some(crate::proto::admin::change_password_request::SecondFactor::RecoveryCode(
                    "ABCD-EFGH-IJKL-MNOP".to_owned(),
                )),
                Some(crate::proto::admin::change_password_request::SecondFactor::RecoveryCode(
                    String::new(),
                )),
            ),
        ] {
            let request = crate::proto::admin::ChangePasswordRequest {
                current_password: "hunter2!".to_owned(),
                new_password: "correct horse battery staple".to_owned(),
                second_factor,
            };

            let kept = request.kept();

            let expected = crate::proto::admin::ChangePasswordRequest {
                current_password: String::new(),
                new_password: String::new(),
                second_factor: kept_factor,
            };
            assert!(kept == expected, "the kept request is the one expected");
            holds_no_secret("ChangePassword", &kept.encode_to_vec());
        }
    }

    #[test]
    fn a_kept_confirmation_or_removal_holds_no_password_or_code() {
        let confirm = crate::proto::admin::ConfirmTotpRequest {
            password: "hunter2!".to_owned(),
            totp_code: "123456".to_owned(),
        };
        assert!(confirm.kept() == crate::proto::admin::ConfirmTotpRequest::default());
        for (second_factor, kept_factor) in [
            (None, None),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::None(())),
                Some(crate::proto::admin::password_proof::SecondFactor::None(())),
            ),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::TotpCode(
                    "654321".to_owned(),
                )),
                Some(crate::proto::admin::password_proof::SecondFactor::TotpCode(String::new())),
            ),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::RecoveryCode(
                    "ABCD-EFGH-IJKL-MNOP".to_owned(),
                )),
                Some(
                    crate::proto::admin::password_proof::SecondFactor::RecoveryCode(String::new()),
                ),
            ),
        ] {
            let remove = crate::proto::admin::RemoveTotpRequest {
                proof: Some(crate::proto::admin::StepUpProof {
                    by: Some(crate::proto::admin::step_up_proof::By::Password(
                        crate::proto::admin::PasswordProof {
                            password: "hunter2!".to_owned(),
                            second_factor,
                        },
                    )),
                }),
            };

            let kept = remove.kept();

            let expected = crate::proto::admin::RemoveTotpRequest {
                proof: Some(crate::proto::admin::StepUpProof {
                    by: Some(crate::proto::admin::step_up_proof::By::Password(
                        crate::proto::admin::PasswordProof {
                            password: String::new(),
                            second_factor: kept_factor,
                        },
                    )),
                }),
            };
            assert!(kept == expected, "the kept request is the one expected");
            holds_no_secret("RemoveTotp", &kept.encode_to_vec());
        }
    }

    #[test]
    fn a_kept_grant_or_revoke_holds_what_was_asked_and_no_password_or_code() {
        let expiry = Some(crate::proto::admin::grant_permission_request::Expiry::ExpiresAt(
            prost_types::Timestamp { seconds: 1_800_000_000, nanos: 0 },
        ));
        let path = "/scaffold.admin.v1.AdminService/ListPermissions";
        let public_id = "01900000-0000-7000-8000-000000000000";
        for (second_factor, kept_factor) in [
            (None, None),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::None(())),
                Some(crate::proto::admin::password_proof::SecondFactor::None(())),
            ),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::TotpCode(
                    "123456".to_owned(),
                )),
                Some(crate::proto::admin::password_proof::SecondFactor::TotpCode(String::new())),
            ),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::RecoveryCode(
                    "ABCD-EFGH-IJKL-MNOP".to_owned(),
                )),
                Some(
                    crate::proto::admin::password_proof::SecondFactor::RecoveryCode(String::new()),
                ),
            ),
        ] {
            let grant = crate::proto::admin::GrantPermissionRequest {
                public_id: public_id.to_owned(),
                method: path.to_owned(),
                proof: Some(crate::proto::admin::StepUpProof {
                    by: Some(crate::proto::admin::step_up_proof::By::Password(
                        crate::proto::admin::PasswordProof {
                            password: "hunter2!".to_owned(),
                            second_factor,
                        },
                    )),
                }),
                expiry,
            };

            let kept = grant.kept();

            let expected = crate::proto::admin::GrantPermissionRequest {
                public_id: public_id.to_owned(),
                method: path.to_owned(),
                proof: Some(crate::proto::admin::StepUpProof {
                    by: Some(crate::proto::admin::step_up_proof::By::Password(
                        crate::proto::admin::PasswordProof {
                            password: String::new(),
                            second_factor: kept_factor,
                        },
                    )),
                }),
                expiry,
            };
            assert!(kept == expected, "the kept request is the one expected");
            holds_no_secret("GrantPermission", &kept.encode_to_vec());
        }
        for (second_factor, kept_factor) in [
            (None, None),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::None(())),
                Some(crate::proto::admin::password_proof::SecondFactor::None(())),
            ),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::TotpCode(
                    "654321".to_owned(),
                )),
                Some(crate::proto::admin::password_proof::SecondFactor::TotpCode(String::new())),
            ),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::RecoveryCode(
                    "ABCD-EFGH-IJKL-MNOP".to_owned(),
                )),
                Some(
                    crate::proto::admin::password_proof::SecondFactor::RecoveryCode(String::new()),
                ),
            ),
        ] {
            let revoke = crate::proto::admin::RevokePermissionRequest {
                public_id: public_id.to_owned(),
                method: path.to_owned(),
                proof: Some(crate::proto::admin::StepUpProof {
                    by: Some(crate::proto::admin::step_up_proof::By::Password(
                        crate::proto::admin::PasswordProof {
                            password: "hunter2!".to_owned(),
                            second_factor,
                        },
                    )),
                }),
            };

            let kept = revoke.kept();

            let expected = crate::proto::admin::RevokePermissionRequest {
                public_id: public_id.to_owned(),
                method: path.to_owned(),
                proof: Some(crate::proto::admin::StepUpProof {
                    by: Some(crate::proto::admin::step_up_proof::By::Password(
                        crate::proto::admin::PasswordProof {
                            password: String::new(),
                            second_factor: kept_factor,
                        },
                    )),
                }),
            };
            assert!(kept == expected, "the kept request is the one expected");
            holds_no_secret("RevokePermission", &kept.encode_to_vec());
        }
        let list = crate::proto::admin::ListPermissionsRequest {
            public_id: public_id.to_owned(),
            after: Some(7),
        };
        assert!(list.kept() == list, "a list asks nothing secret");
    }

    #[test]
    fn a_kept_cron_switch_holds_its_key_and_which_way_it_switches() {
        let on = crate::proto::admin::set_cron_enabled_request::Switch::On(());
        let off = crate::proto::admin::set_cron_enabled_request::Switch::Off(());
        for (way, switch) in [("on", Some(on)), ("off", Some(off)), ("unset", None)] {
            let set = crate::proto::admin::SetCronEnabledRequest {
                key: "prune-cron-runs".to_owned(),
                switch,
            };
            assert!(set.kept() == set, "{way}: a switch asks nothing secret");
        }
        let list = crate::proto::admin::ListCronsRequest {};
        assert!(list.kept() == list, "a list asks nothing");
    }

    #[test]
    fn a_kept_passkey_addition_or_removal_holds_what_was_asked_and_no_password_or_code() {
        let begin = crate::proto::admin::BeginAddPasskeyRequest {};
        assert!(begin.kept() == begin, "a begin asks nothing secret");
        let list = crate::proto::admin::ListPasskeysRequest {};
        assert!(list.kept() == list, "a list asks nothing secret");
        let (challenge, client_data_json, attestation_object) =
            (vec![7; 32], b"{\"type\":\"webauthn.create\"}".to_vec(), vec![0xa3, 1, 2]);
        for (second_factor, kept_factor) in [
            (None, None),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::None(())),
                Some(crate::proto::admin::password_proof::SecondFactor::None(())),
            ),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::TotpCode(
                    "123456".to_owned(),
                )),
                Some(crate::proto::admin::password_proof::SecondFactor::TotpCode(String::new())),
            ),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::RecoveryCode(
                    "ABCD-EFGH-IJKL-MNOP".to_owned(),
                )),
                Some(
                    crate::proto::admin::password_proof::SecondFactor::RecoveryCode(String::new()),
                ),
            ),
        ] {
            let finish = crate::proto::admin::FinishAddPasskeyRequest {
                name: "Laptop".to_owned(),
                challenge: challenge.clone(),
                client_data_json: client_data_json.clone(),
                attestation_object: attestation_object.clone(),
                proof: Some(crate::proto::admin::StepUpProof {
                    by: Some(crate::proto::admin::step_up_proof::By::Password(
                        crate::proto::admin::PasswordProof {
                            password: "hunter2!".to_owned(),
                            second_factor,
                        },
                    )),
                }),
            };

            let kept = finish.kept();

            let expected = crate::proto::admin::FinishAddPasskeyRequest {
                name: "Laptop".to_owned(),
                challenge: challenge.clone(),
                client_data_json: client_data_json.clone(),
                attestation_object: attestation_object.clone(),
                proof: Some(crate::proto::admin::StepUpProof {
                    by: Some(crate::proto::admin::step_up_proof::By::Password(
                        crate::proto::admin::PasswordProof {
                            password: String::new(),
                            second_factor: kept_factor,
                        },
                    )),
                }),
            };
            assert!(kept == expected, "the kept request is the one expected");
            holds_no_secret("FinishAddPasskey", &kept.encode_to_vec());
        }
        for (second_factor, kept_factor) in [
            (None, None),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::None(())),
                Some(crate::proto::admin::password_proof::SecondFactor::None(())),
            ),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::TotpCode(
                    "654321".to_owned(),
                )),
                Some(crate::proto::admin::password_proof::SecondFactor::TotpCode(String::new())),
            ),
            (
                Some(crate::proto::admin::password_proof::SecondFactor::RecoveryCode(
                    "ABCD-EFGH-IJKL-MNOP".to_owned(),
                )),
                Some(
                    crate::proto::admin::password_proof::SecondFactor::RecoveryCode(String::new()),
                ),
            ),
        ] {
            let remove = crate::proto::admin::RemovePasskeyRequest {
                credential_id: vec![9; 16],
                proof: Some(crate::proto::admin::StepUpProof {
                    by: Some(crate::proto::admin::step_up_proof::By::Password(
                        crate::proto::admin::PasswordProof {
                            password: "hunter2!".to_owned(),
                            second_factor,
                        },
                    )),
                }),
            };

            let kept = remove.kept();

            let expected = crate::proto::admin::RemovePasskeyRequest {
                credential_id: vec![9; 16],
                proof: Some(crate::proto::admin::StepUpProof {
                    by: Some(crate::proto::admin::step_up_proof::By::Password(
                        crate::proto::admin::PasswordProof {
                            password: String::new(),
                            second_factor: kept_factor,
                        },
                    )),
                }),
            };
            assert!(kept == expected, "the kept request is the one expected");
            holds_no_secret("RemovePasskey", &kept.encode_to_vec());
        }
    }
}
