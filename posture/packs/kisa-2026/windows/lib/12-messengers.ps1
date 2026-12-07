# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Messenger display names (regex, matched at the start of DisplayName); the Korean names of KakaoTalk and NateOn
# are \u escapes because the script is ASCII only. MESSENGER_PUBLISHERS is matched at the start of Publisher.
$MESSENGERS = 'KakaoTalk|LINE|Telegram|WhatsApp|Skype|Discord|NateOn|WeChat|Viber|Signal|Facebook Messenger|Messenger|\uCE74\uCE74\uC624\uD1A1|\uB124\uC774\uD2B8\uC628'
$MESSENGER_PUBLISHERS = 'Kakao|SK Communications|Telegram|WhatsApp|Discord|LINE Corporation|LY Corporation|Tencent|Viber|Signal Messenger'
