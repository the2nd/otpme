#!/bin/bash
#
# The push script of otp_push tokens: mails the OTP to the user, with curl.
#
#   push_script.sh <user name> <phone number> <mail address>
#
# The OTP is in $OTP. OTPme also gives the smtp_relay_* config parameters,
# as SMTP_SERVER, SMTP_PORT, SMTP_STARTTLS, SMTP_AUTH, SMTP_USERNAME and
# SMTP_PASSWORD, and push_token_mail_from as MAIL_FROM. Only the script of
# the config parameter default_otp_push_script gets them.
#
# PUSH_TYPE is how to send it, "mail" or "sms". The address is there for
# this one only, and this script sends mails.
#
# Instead of an OTP, OTPme may send a text in $NOTICE, with $OTP empty: the
# OTPs of the token go to another address now, and this is the old one.
#
# Anything but an exit code of 0 tells OTPme that the OTP was not sent.

SUBJECT="Your one-time password"
# OTPme waits 20 seconds for us.
TIMEOUT=18

USER_NAME="$1"
MAIL_TO="$3"
SMTP_SERVER="${SMTP_SERVER:-127.0.0.1}"
SMTP_PORT="${SMTP_PORT:-25}"
# The address of "OTPme <otpme@example.org>".
FROM_ADDRESS="${MAIL_FROM##*<}"
FROM_ADDRESS="${FROM_ADDRESS%%>*}"

mail_text () {
	if [ -n "$NOTICE" ] ; then
		printf 'Hello %s,\n\n%s\n' "$USER_NAME" "$NOTICE"
		return
	fi
	cat <<-EOF
	Hello $USER_NAME,

	your one-time password is: $OTP

	Log in again with your push password and this one-time password right
	behind it, as one word. It is good for five minutes and for one login.

	You did not try to log in? Then somebody knows your push password.
	Please change it.
	EOF
}

fail () {
	echo "$1" >&2
	exit 1
}

# A value for the config of curl, in quotes.
quote () {
	local value="${1//\\/\\\\}"
	printf '"%s"' "${value//\"/\\\"}"
}

# Neither the OTP nor the password may be an argument of a program, every
# user of the node can see those. printf is a builtin of bash.
mail_message () {
	# Not the OTP in here: a locked phone shows the subject.
	printf 'From: %s\n' "$MAIL_FROM"
	printf 'To: <%s>\n' "$MAIL_TO"
	printf 'Subject: %s\n' "$SUBJECT"
	printf 'Date: %s\n' "$(LC_ALL=C date -R)"
	printf 'Message-ID: <%s.%s@%s>\n' "$(date +%s)" "$$$RANDOM" "${FROM_ADDRESS##*@}"
	# No out of office mails.
	printf 'Auto-Submitted: auto-generated\n'
	printf 'MIME-Version: 1.0\n'
	printf 'Content-Type: text/plain; charset=utf-8\n'
	printf 'Content-Transfer-Encoding: 8bit\n'
	printf '\n'
	mail_text
}

curl_config () {
	local protocol="smtp" server="$SMTP_SERVER"
	# The port of SMTP over TLS.
	[ "$SMTP_PORT" = "465" ] && protocol="smtps"
	[[ "$server" == *:* ]] && server="[$server]"
	printf 'url = %s\n' "$(quote "$protocol://$server:$SMTP_PORT")"
	printf 'mail-from = %s\n' "$(quote "<$FROM_ADDRESS>")"
	printf 'mail-rcpt = %s\n' "$(quote "<$MAIL_TO>")"
	# TLS or nothing.
	[ "$SMTP_STARTTLS" = "True" ] && printf 'ssl-reqd\n'
	# The relay on this node often has a self-signed cert.
	case "$SMTP_SERVER" in
		127.0.0.1|::1|localhost) printf 'insecure\n' ;;
	esac
	if [ "$SMTP_AUTH" = "True" ] ; then
		printf 'user = %s\n' "$(quote "$SMTP_USERNAME:$SMTP_PASSWORD")"
	fi
}

[ $# -ge 3 ] || fail "Usage: push_script.sh <user name> <phone number> <mail address>"
[ "${PUSH_TYPE:-mail}" = "mail" ] || fail "This script sends mails only, not: $PUSH_TYPE"
command -v curl > /dev/null || fail "curl is not installed."
[ -n "$OTP" ] || [ -n "$NOTICE" ] || fail "Got no OTP."
[ -n "$NOTICE" ] && SUBJECT="Your one-time passwords go to another address"
[ -n "$MAIL_FROM" ] || fail "No sender, please set push_token_mail_from. Only the script of default_otp_push_script gets it."
[ -n "$MAIL_TO" ] || fail "User $USER_NAME has no mail address, see push_token_mail_attribute."
# One address. A list in the attribute would send it to all of them.
[[ "$MAIL_TO" =~ [[:space:][:cntrl:],\;\<\>] ]] && fail "Invalid mail address of user $USER_NAME."
[[ "$MAIL_FROM" =~ [[:cntrl:]] ]] && fail "Invalid sender, see push_token_mail_from."
if [ "$SMTP_AUTH" = "True" ] ; then
	if [ -z "$SMTP_USERNAME" ] || [ -z "$SMTP_PASSWORD" ] ; then
		fail "smtp_relay_auth is set, but not smtp_relay_username and smtp_relay_password."
	fi
	if [ "$SMTP_STARTTLS" != "True" ] && [ "$SMTP_PORT" != "465" ] ; then
		fail "The password of the relay is not sent unencrypted, please set smtp_relay_starttls."
	fi
fi

# -q: not the .curlrc of the user we run as. The config comes through a
# pipe, the message from stdin.
mail_message | curl -q --silent --show-error --noproxy '*' \
	--max-time "$TIMEOUT" --crlf --upload-file - \
	--config <(curl_config) || fail "Failed to send mail."
