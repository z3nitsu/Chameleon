# SPDX-License-Identifier: GPL-3.0-or-later
"""Emit the reviewed completion receipt for the quiet Blackout control."""

if __name__ == "__main__":
    print('{"event":"parent_completed","exit_code":0,"fixture_id":"blackout-quiet","schema_version":1,"source":"fixture"}')
