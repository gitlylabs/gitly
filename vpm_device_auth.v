// Copyright (c) 2019-2026 Alexander Medvednikov. All rights reserved.
// Use of this source code is governed by a GPL license that can be found in the LICENSE file.
module main

// This file implements the device authorization grant used by `v login
// --method=device`. Approved codes are exchanged for scoped Gitly API tokens,
// so the CLI receives an ordinary `glt_...` credential without ever seeing the
// user's session cookie.

import crypto.rand
import crypto.sha256
import crypto.subtle
import encoding.hex
import net.http
import net.urllib
import time
import veb

const vpm_device_code_ttl_secs = 900
const vpm_device_poll_interval_secs = 5
const vpm_device_token_ttl_secs = 30 * 24 * 3600
const vpm_device_user_code_cookie = 'vpm_device_user_code'
const vpm_device_csrf_cookie = 'vpm_device_csrf'
const vpm_device_user_code_alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'

struct VpmDeviceAuth {
	id int @[primary; sql: serial]
mut:
	device_code_hash string @[unique]
	user_code        string @[unique]
	status           string
	created_at       int
	expires_at       int
	interval_secs    int
	last_polled_at   int
	user_id          int
	pending_token    string @[json: '-']
}

struct VpmDeviceCodeResponse {
	device_code      string
	user_code        string
	verification_uri string
	expires_in       int
	interval         int
}

struct VpmDeviceTokenResponse {
	access_token string
	token_type   string
	username     string
}

@['/api/auth/device/code'; post]
pub fn (mut app App) api_vpm_device_code(mut ctx Context) veb.Result {
	origin := vpm_request_origin(ctx) or { return ctx.vpm_json_error(400, 'invalid request host') }
	device_code := vpm_random_hex(32) or {
		return ctx.vpm_json_error(500, 'could not create a device code')
	}
	user_code := vpm_new_device_user_code(mut app) or {
		return ctx.vpm_json_error(500, 'could not create a user code')
	}
	now := int(time.now().unix())
	row := VpmDeviceAuth{
		device_code_hash: sha256.sum(device_code.bytes()).hex()
		user_code:        user_code
		status:           'pending'
		created_at:       now
		expires_at:       now + vpm_device_code_ttl_secs
		interval_secs:    vpm_device_poll_interval_secs
		last_polled_at:   0
	}
	sql app.db {
		insert row into VpmDeviceAuth
	} or {
		return ctx.vpm_json_error(500, 'could not create a device code')
	}
	return ctx.json(VpmDeviceCodeResponse{
		device_code:      device_code
		user_code:        user_code
		verification_uri: '${origin}/device'
		expires_in:       vpm_device_code_ttl_secs
		interval:         vpm_device_poll_interval_secs
	})
}

pub fn (mut app App) vpm_device_page(mut ctx Context) veb.Result {
	mut code := ctx.query['user_code'].trim_space().to_upper()
	if vpm_valid_device_user_code(code) {
		ctx.set_cookie(http.Cookie{
			name:      vpm_device_user_code_cookie
			value:     code
			path:      '/'
			max_age:   vpm_device_code_ttl_secs
			http_only: true
			same_site: .same_site_lax_mode
			secure:    app.config.cookie_secure
		})
	} else {
		code = ctx.get_cookie(vpm_device_user_code_cookie) or { '' }
	}
	csrf := vpm_random_hex(32) or {
		return ctx.html('<!DOCTYPE html><html><body><h1>Authorization unavailable</h1></body></html>')
	}
	ctx.set_cookie(http.Cookie{
		name:      vpm_device_csrf_cookie
		value:     csrf
		path:      '/'
		max_age:   vpm_device_code_ttl_secs
		http_only: true
		same_site: .same_site_lax_mode
		secure:    app.config.cookie_secure
	})
	escaped_code := html_escape_text(code)
	if !ctx.logged_in {
		mut login_url := '/login'
		if code != '' {
			login_url = '/login?user_code=${urllib.query_escape(code)}'
		}
		return ctx.html('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Authorize VPM CLI — Gitly</title></head><body style="font-family:sans-serif;max-width:640px;margin:4em auto;padding:0 1em;"><h1>Authorize VPM CLI</h1><p>Enter this code on the device: <strong>${escaped_code}</strong></p><p><a href="${html_escape_text(login_url)}">Log in to Gitly</a> to continue.</p></body></html>')
	}
	return ctx.html('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Authorize VPM CLI — Gitly</title></head><body style="font-family:sans-serif;max-width:640px;margin:4em auto;padding:0 1em;"><h1>Authorize VPM CLI</h1><p>Signing in as <strong>${html_escape_text(ctx.user.username)}</strong>. Confirm the code shown by the CLI: <strong>${escaped_code}</strong></p><form method="post" action="/device/authorize"><input type="hidden" name="csrf_token" value="${html_escape_text(csrf)}"><input type="hidden" name="user_code" value="${escaped_code}"><label for="vpm_user_code">Device code</label> <input id="vpm_user_code" name="user_code" value="${escaped_code}" required><button type="submit">Authorize VPM CLI</button></form></body></html>')
}

pub fn (mut app App) vpm_device_authorize(mut ctx Context) veb.Result {
	if !ctx.logged_in {
		return ctx.vpm_json_error(401, 'authentication required')
	}
	if !request_source_is_same_origin(ctx) {
		return ctx.vpm_json_error(403, 'cross-site authorization refused')
	}
	cookie_csrf := ctx.get_cookie(vpm_device_csrf_cookie) or { '' }
	form_csrf := ctx.form['csrf_token'] or { '' }
	if cookie_csrf == '' || form_csrf == ''
		|| subtle.constant_time_compare(cookie_csrf.bytes(), form_csrf.bytes()) != 1 {
		return ctx.vpm_json_error(403, 'invalid CSRF token')
	}
	mut user_code := ctx.form['user_code'] or { ctx.get_cookie(vpm_device_user_code_cookie) or { '' } }
	user_code = user_code.trim_space().to_upper()
	if !vpm_valid_device_user_code(user_code) {
		return ctx.vpm_json_error(400, 'invalid user code')
	}
	rows := sql app.db {
		select from VpmDeviceAuth where user_code == user_code limit 1
	} or { []VpmDeviceAuth{} }
	if rows.len != 1 {
		return ctx.vpm_json_error(404, 'device code not found')
	}
	auth := rows.first()
	now := int(time.now().unix())
	if auth.status != 'pending' || auth.expires_at <= now {
		return ctx.vpm_json_error(400, 'device code is no longer valid')
	}
	user_id := ctx.user.id
	token_id, plain := app.add_scoped_api_token(user_id, 'vpm-cli', [api_token_scope_api],
		now + vpm_device_token_ttl_secs) or {
		return ctx.vpm_json_error(500, 'could not issue an API token')
	}
	approved := 'approved'
	pending := 'pending'
	sql app.db {
		update VpmDeviceAuth set status = approved, user_id = user_id, pending_token = plain
			where id == auth.id && status == pending
	} or {
		app.delete_api_token(user_id, token_id) or {}
		return ctx.vpm_json_error(500, 'could not approve the device code')
	}
	confirmed := sql app.db {
		select from VpmDeviceAuth where id == auth.id limit 1
	} or { []VpmDeviceAuth{} }
	if confirmed.len != 1 || confirmed.first().pending_token != plain {
		app.delete_api_token(user_id, token_id) or {}
		return ctx.vpm_json_error(409, 'device code was already approved')
	}
	for cookie_name in [vpm_device_csrf_cookie, vpm_device_user_code_cookie] {
		ctx.set_cookie(http.Cookie{
			name:      cookie_name
			value:     ''
			path:      '/'
			max_age:   -1
			http_only: true
			same_site: .same_site_lax_mode
			secure:    app.config.cookie_secure
		})
	}
	return ctx.html('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>VPM CLI authorized — Gitly</title></head><body style="font-family:sans-serif;max-width:640px;margin:4em auto;padding:0 1em;"><h1>VPM CLI authorized</h1><p>You can close this tab and return to your terminal.</p></body></html>')
}

@['/api/auth/device/token'; get]
pub fn (mut app App) api_vpm_device_token(mut ctx Context) veb.Result {
	device_code := ctx.query['device_code'].trim_space()
	if device_code == '' || device_code.len > 512 {
		return ctx.vpm_json_error(400, 'invalid_grant')
	}
	hashed := sha256.sum(device_code.bytes()).hex()
	rows := sql app.db {
		select from VpmDeviceAuth where device_code_hash == hashed limit 1
	} or { []VpmDeviceAuth{} }
	if rows.len != 1 {
		return ctx.vpm_json_error(400, 'invalid_grant')
	}
	auth := rows.first()
	now := int(time.now().unix())
	interval := if auth.interval_secs > 0 {
		auth.interval_secs
	} else {
		vpm_device_poll_interval_secs
	}
	if auth.last_polled_at > 0 && now - auth.last_polled_at < interval {
		return ctx.vpm_json_error(400, 'slow_down')
	}
	sql app.db {
		update VpmDeviceAuth set last_polled_at = now where id == auth.id
	} or {}
	if auth.status == 'consumed' {
		return ctx.vpm_json_error(400, 'invalid_grant')
	}
	if auth.expires_at <= now {
		return ctx.vpm_json_error(400, 'expired_token')
	}
	match auth.status {
		'pending' {
			return ctx.vpm_json_error(400, 'authorization_pending')
		}
		'denied' {
			return ctx.vpm_json_error(400, 'access_denied')
		}
		'approved' {}
		else {
			return ctx.vpm_json_error(400, 'invalid_grant')
		}
	}
	// Only the request whose conditional UPDATE returns a row receives the
	// plaintext; a concurrent poll on the same code sees an empty result.
	table := sql_table('VpmDeviceAuth')
	query := 'update ${table} set ${sql_table('status')} = ${sql_literal('consumed')}, ' +
		'${sql_table('pending_token')} = ' + "''" + ', ${sql_table('last_polled_at')} = ${now} ' +
		'where ${sql_table('device_code_hash')} = ${sql_literal(hashed)} ' +
		'and ${sql_table('status')} = ${sql_literal('approved')} ' +
		'returning ${sql_table('pending_token')}, ${sql_table('user_id')}'
	consumed := db_exec_values(mut app.db, query) or {
		return ctx.vpm_json_error(500, 'could not consume the device code')
	}
	if consumed.len != 1 || consumed[0].len < 2 || consumed[0][0] == '' {
		return ctx.vpm_json_error(400, 'invalid_grant')
	}
	plain := consumed[0][0]
	user_id := consumed[0][1].int()
	user := app.get_user_by_id(user_id) or { return ctx.vpm_json_error(400, 'invalid_grant') }
	return ctx.json(VpmDeviceTokenResponse{
		access_token: plain
		token_type:   'bearer'
		username:     user.username
	})
}

fn vpm_random_hex(byte_count int) !string {
	return hex.encode(rand.bytes(byte_count)!)
}

fn vpm_valid_device_user_code(code string) bool {
	if code.len != 9 || code[4] != `-` {
		return false
	}
	alphabet := vpm_device_user_code_alphabet.bytes()
	for i, ch in code.bytes() {
		if i == 4 {
			continue
		}
		if !alphabet.any(ch == it) {
			return false
		}
	}
	return true
}

fn vpm_new_device_user_code(mut app App) !string {
	alphabet := vpm_device_user_code_alphabet.bytes()
	for _ in 0 .. 16 {
		bytes := rand.bytes(8)!
		mut chars := []u8{cap: 9}
		for b in bytes {
			chars << alphabet[int(b) % alphabet.len]
		}
		chars.insert(4, `-`)
		code := chars.bytestr()
		existing := sql app.db {
			select from VpmDeviceAuth where user_code == code limit 1
		} or { []VpmDeviceAuth{} }
		if existing.len == 0 {
			return code
		}
	}
	return error('could not allocate a unique user code')
}
