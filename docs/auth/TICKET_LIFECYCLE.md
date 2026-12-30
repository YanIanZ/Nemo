# Login tickets

Kelp issues opaque tickets through login and refresh. An unused ticket expires after 120 seconds. Redemption, single-use enforcement, bans and revocation are Kelp responsibilities. Never send a ticket to an external provider or log it. Nemo tracks up to 2048 issuance timestamps. Its aging counter estimates elapsed windows and cannot establish redemption or actual expiration. Kelp telemetry is required for those measurements. An uncertain operation requires explicit recovery.
