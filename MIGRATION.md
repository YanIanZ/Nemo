# Migration

Reviewed Comfort main and Wureta HTTPS AIO reference checkout 2bca2a7 and its
local working sources. Local Wureta edits mean the commit alone does not reproduce
the reference. The Python QA implementation is the reference for the already
tested local Kelp ticket bridge. The Rust service currently covers discovery.
Move the ticket bridge next, using the Kelp control socket as the account
authority. Wureta source, accounts and credential data are outside migration.
