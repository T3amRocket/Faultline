-- People sometimes type their password into the name field. So failed logins are
-- counted under a keyed hash of the typed name, and forgotten after a day.
DROP TABLE login_failures;
CREATE TABLE login_failures (
    name_tag    TEXT PRIMARY KEY,
    count       INTEGER NOT NULL,
    last_ms     INTEGER NOT NULL
) STRICT;
