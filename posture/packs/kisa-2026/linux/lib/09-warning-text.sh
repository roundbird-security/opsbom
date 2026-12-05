# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# warning_text FILE - FILE holds a warning word (English or Korean)
warning_text() { grep -Eiq '(authori[sz]ed|unauthori[sz]ed|warning|prohibited|monitor|legal|허가|경고|금지)' "$1" 2>/dev/null; }
