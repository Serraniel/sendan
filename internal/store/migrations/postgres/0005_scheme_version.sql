-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Which version of the wire format produced an upload.
--
-- The specification already requires this. §11 says a server may support
-- several versions at once and that "which one applies is determined by the
-- stored record, never by client-supplied input" - which presupposes that the
-- record says so, and until now no column did. With one version in existence
-- the rule was vacuous; the first v2 record is the moment it has to be true.
--
-- Added while there is exactly one value, so that retiring a primitive is a
-- code change rather than a schema change written under time pressure. See
-- #396.
--
-- Nullable rather than defaulted to 1, because a compatibility upload shares
-- this row and is not in this specification at all: its client encrypts with a
-- key this server never sees, under Firefox Send's key schedule. NULL therefore
-- means "not this specification", and the descriptor omits the field rather
-- than claiming v1 for something that is not.
ALTER TABLE uploads ADD COLUMN scheme_version INTEGER;

-- Rows that predate this migration were written by an implementation that only
-- ever produced version 1, so stating it is accurate rather than a guess. A
-- compatibility row has no wrapped file key and is left alone.
UPDATE uploads SET scheme_version = 1
 WHERE wrapped_file_key IS NOT NULL AND octet_length(wrapped_file_key) > 0;
