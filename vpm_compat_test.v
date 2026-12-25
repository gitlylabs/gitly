module main

import crypto.sha256
import encoding.base64
import git
import json2
import net.http
import os
import time
import veb

fn vpm_test_context(method http.Method, auth string, data string) Context {
	mut header := http.new_header()
	header.set(.host, 'gitly.example.test')
	if auth != '' {
		header.set(.authorization, auth)
	}
	return Context{
		Context: veb.Context{
			req:   http.Request{ method: method, header: header, data: data }
			query: map[string]string{}
			form:  map[string]string{}
			res:   http.Response{ header: http.new_header() }
		}
	}
}

fn vpm_test_publish_body(name string, version string, content string, repo_url string) string {
	sum := sha256.sum(content.bytes()).hex()
	return json2.encode(VpmPublishPayload{
		info:       VpmModuleInfo{
			name:     name
			version:  version
			checksum: 'sha256:${sum}'
		}
		archive:    base64.encode(content.bytes())
		repository: repo_url
	})
}

fn test_vpm_publish_contract_on_gitly() {
	$if sqlite ? {
		root := os.join_path(os.temp_dir(), 'gitly_vpm_compat_${os.getpid()}')
		os.rmdir_all(root) or {}
		os.mkdir_all(root)!
		defer {
			os.rmdir_all(root) or {}
		}
		mut app := platform_test_app(root)!
		defer {
			app.db.close() or {}
		}
		insert_platform_user(mut app, 1, 'alice', false)!
		insert_platform_user(mut app, 2, 'bob', false)!
		bare := os.join_path(root, 'repos', 'alice', 'demo.git')
		os.mkdir_all(os.dir(bare))!
		assert git.Git.exec(['init', '--bare', bare]).exit_code == 0
		repo := insert_platform_repo(mut app, 1, 1, 'alice', 'demo', bare, true)!
		_, alice_token := app.add_scoped_api_token(1, 'vpm', [api_token_scope_api],
			int(time.now().unix()) + 3600)!
		_, bob_token := app.add_scoped_api_token(2, 'vpm', [api_token_scope_api],
			int(time.now().unix()) + 3600)!
		alice_auth := 'Bearer ${alice_token}'
		bob_auth := 'Bearer ${bob_token}'
		repo_url := 'https://gitly.example.test/alice/demo'

		// Identity and repository access endpoints used by the CLI and registry.
		mut me_ctx := vpm_test_context(.get, alice_auth, '')
		app.api_vpm_me(mut me_ctx)
		assert me_ctx.res.status_code == 200, me_ctx.res.body
		me := json2.decode[VpmMeResponse](me_ctx.res.body)!
		assert me.username == 'alice'
		mut anon_ctx := vpm_test_context(.get, '', '')
		app.api_vpm_me(mut anon_ctx)
		assert anon_ctx.res.status_code == 401

		mut access_ctx := vpm_test_context(.get, alice_auth, '')
		app.api_vpm_repo_access(mut access_ctx, 'alice', 'demo')
		assert access_ctx.res.status_code == 200
		assert json2.decode[VpmRepoAccessResponse](access_ctx.res.body)!.push
		mut bob_access_ctx := vpm_test_context(.get, bob_auth, '')
		app.api_vpm_repo_access(mut bob_access_ctx, 'alice', 'demo')
		assert !json2.decode[VpmRepoAccessResponse](bob_access_ctx.res.body)!.push

		payload := vpm_test_publish_body('alice.demo', '1.0.0', 'module archive bytes', repo_url)
		mut unauth_ctx := vpm_test_context(.post, '', payload)
		app.api_vpm_publish(mut unauth_ctx, 'alice.demo', '1.0.0')
		assert unauth_ctx.res.status_code == 401

		bad_sum := payload.replace(sha256.sum('module archive bytes'.bytes()).hex(), 'deadbeef')
		mut bad_ctx := vpm_test_context(.post, alice_auth, bad_sum)
		app.api_vpm_publish(mut bad_ctx, 'alice.demo', '1.0.0')
		assert bad_ctx.res.status_code == 400

		mut bob_ctx := vpm_test_context(.post, bob_auth, payload)
		app.api_vpm_publish(mut bob_ctx, 'alice.demo', '1.0.0')
		assert bob_ctx.res.status_code == 403

		foreign := vpm_test_publish_body('alice.demo', '1.0.0', 'module archive bytes',
			'https://other.example.test/alice/demo')
		mut foreign_ctx := vpm_test_context(.post, alice_auth, foreign)
		app.api_vpm_publish(mut foreign_ctx, 'alice.demo', '1.0.0')
		assert foreign_ctx.res.status_code == 403

		wrong_ns := vpm_test_publish_body('bob.demo', '1.0.0', 'module archive bytes', repo_url)
		mut wrong_ctx := vpm_test_context(.post, alice_auth, wrong_ns)
		app.api_vpm_publish(mut wrong_ctx, 'bob.demo', '1.0.0')
		assert wrong_ctx.res.status_code == 403

		mut ok_ctx := vpm_test_context(.post, alice_auth, payload)
		app.api_vpm_publish(mut ok_ctx, 'alice.demo', '1.0.0')
		assert ok_ctx.res.status_code == 200, ok_ctx.res.body
		artifacts := app.list_repo_packages(repo.id)
		assert artifacts.len == 1
		assert artifacts[0].package_type == vpm_package_type
		assert artifacts[0].name == 'alice.demo'
		assert artifacts[0].version == '1.0.0'

		// Idempotent retry and immutable version check.
		mut retry_ctx := vpm_test_context(.post, alice_auth, payload)
		app.api_vpm_publish(mut retry_ctx, 'alice.demo', '1.0.0')
		assert retry_ctx.res.status_code == 200
		different := vpm_test_publish_body('alice.demo', '1.0.0', 'different bytes', repo_url)
		mut conflict_ctx := vpm_test_context(.post, alice_auth, different)
		app.api_vpm_publish(mut conflict_ctx, 'alice.demo', '1.0.0')
		assert conflict_ctx.res.status_code == 409

		yank_body := json2.encode(VpmYankPayload{ repository: repo_url })
		mut yank_ctx := vpm_test_context(.post, alice_auth, yank_body)
		app.api_vpm_yank(mut yank_ctx, 'alice.demo', '1.0.0')
		assert yank_ctx.res.status_code == 200, yank_ctx.res.body
		assert app.list_repo_packages(repo.id)[0].yanked
		mut unyank_ctx := vpm_test_context(.post, alice_auth, yank_body)
		app.api_vpm_unyank(mut unyank_ctx, 'alice.demo', '1.0.0')
		assert unyank_ctx.res.status_code == 200, unyank_ctx.res.body
		assert !app.list_repo_packages(repo.id)[0].yanked
	} $else {
		assert true
	}
}

fn test_vpm_device_login_lifecycle_on_gitly() {
	$if sqlite ? {
		root := os.join_path(os.temp_dir(), 'gitly_vpm_device_${os.getpid()}')
		os.rmdir_all(root) or {}
		os.mkdir_all(root)!
		defer {
			os.rmdir_all(root) or {}
		}
		mut app := platform_test_app(root)!
		defer {
			app.db.close() or {}
		}
		insert_platform_user(mut app, 1, 'alice', false)!

		mut code_ctx := vpm_test_context(.post, '', '')
		app.api_vpm_device_code(mut code_ctx)
		assert code_ctx.res.status_code == 200, code_ctx.res.body
		code := json2.decode[VpmDeviceCodeResponse](code_ctx.res.body)!
		assert code.device_code.len == 64
		assert vpm_valid_device_user_code(code.user_code)
		assert code.verification_uri == 'https://gitly.example.test/device'
		assert code.expires_in == 900
		assert code.interval == 5

		mut poll_ctx := vpm_test_context(.get, '', '')
		poll_ctx.query['device_code'] = code.device_code
		app.api_vpm_device_token(mut poll_ctx)
		assert poll_ctx.res.status_code == 400
		assert json2.decode[map[string]string](poll_ctx.res.body)!['error'] == 'authorization_pending'
		mut fast_ctx := vpm_test_context(.get, '', '')
		fast_ctx.query['device_code'] = code.device_code
		app.api_vpm_device_token(mut fast_ctx)
		assert json2.decode[map[string]string](fast_ctx.res.body)!['error'] == 'slow_down'

		mut page_ctx := vpm_test_context(.get, '', '')
		page_ctx.query['user_code'] = code.user_code
		app.vpm_device_page(mut page_ctx)
		assert page_ctx.res.status_code == 200
		assert page_ctx.res.body.contains('/login?user_code=${code.user_code}')
		assert page_ctx.res.body.contains(code.user_code)

		csrf := vpm_random_hex(32)!
		mut anon_ctx := vpm_test_context(.post, '', '')
		anon_ctx.form['csrf_token'] = csrf
		anon_ctx.form['user_code'] = code.user_code
		anon_ctx.req.header.set(.cookie, 'vpm_device_csrf=${csrf}')
		app.vpm_device_authorize(mut anon_ctx)
		assert anon_ctx.res.status_code == 401

		mut logged_page := vpm_test_context(.get, '', '')
		logged_page.logged_in = true
		logged_page.user = app.get_user_by_id(1) or { panic('alice missing') }
		logged_page.query['user_code'] = code.user_code
		app.vpm_device_page(mut logged_page)
		assert logged_page.res.status_code == 200
		assert logged_page.res.body.contains('Authorize VPM CLI')
		assert logged_page.res.body.contains('name="csrf_token"')

		mut bad_csrf := vpm_test_context(.post, '', '')
		bad_csrf.logged_in = true
		bad_csrf.user = app.get_user_by_id(1) or { panic('alice missing') }
		bad_csrf.form['csrf_token'] = 'wrong'
		bad_csrf.form['user_code'] = code.user_code
		bad_csrf.req.header.set(.cookie, 'vpm_device_csrf=${csrf}')
		app.vpm_device_authorize(mut bad_csrf)
		assert bad_csrf.res.status_code == 403

		mut cross_origin := vpm_test_context(.post, '', '')
		cross_origin.logged_in = true
		cross_origin.user = app.get_user_by_id(1) or { panic('alice missing') }
		cross_origin.form['csrf_token'] = csrf
		cross_origin.form['user_code'] = code.user_code
		cross_origin.req.header.set(.cookie, 'vpm_device_csrf=${csrf}')
		cross_origin.req.header.set(.origin, 'https://evil.example.test')
		app.vpm_device_authorize(mut cross_origin)
		assert cross_origin.res.status_code == 403

		mut auth_ctx := vpm_test_context(.post, '', '')
		auth_ctx.logged_in = true
		auth_ctx.user = app.get_user_by_id(1) or { panic('alice missing') }
		auth_ctx.form['csrf_token'] = csrf
		auth_ctx.form['user_code'] = code.user_code
		auth_ctx.req.header.set(.cookie, 'vpm_device_csrf=${csrf}')
		auth_ctx.req.header.set(.origin, 'https://gitly.example.test')
		app.vpm_device_authorize(mut auth_ctx)
		assert auth_ctx.res.status_code == 200, auth_ctx.res.body

		rows := sql app.db {
			select from VpmDeviceAuth where user_code == code.user_code limit 1
		}!
		assert rows.len == 1
		approved := rows.first()
		assert approved.status == 'approved'
		assert approved.user_id == 1
		assert approved.pending_token.starts_with('glt_')
		assert app.list_user_api_tokens(1).len == 1

		approved_id := approved.id
		sql app.db {
			update VpmDeviceAuth set last_polled_at = 0 where id == approved_id
		}!
		mut token_ctx := vpm_test_context(.get, '', '')
		token_ctx.query['device_code'] = code.device_code
		app.api_vpm_device_token(mut token_ctx)
		assert token_ctx.res.status_code == 200, token_ctx.res.body
		tok := json2.decode[VpmDeviceTokenResponse](token_ctx.res.body)!
		assert tok.access_token == approved.pending_token
		assert tok.token_type == 'bearer'
		assert tok.username == 'alice'

		mut me_ctx := vpm_test_context(.get, 'Bearer ${tok.access_token}', '')
		app.api_vpm_me(mut me_ctx)
		assert me_ctx.res.status_code == 200, me_ctx.res.body

		sql app.db {
			update VpmDeviceAuth set last_polled_at = 0 where id == approved_id
		}!
		mut second_ctx := vpm_test_context(.get, '', '')
		second_ctx.query['device_code'] = code.device_code
		app.api_vpm_device_token(mut second_ctx)
		assert second_ctx.res.status_code == 400
		assert json2.decode[map[string]string](second_ctx.res.body)!['error'] == 'invalid_grant'
		consumed := sql app.db {
			select from VpmDeviceAuth where id == approved_id limit 1
		}!
		assert consumed.first().status == 'consumed'
		assert consumed.first().pending_token == ''

		mut expired_code_ctx := vpm_test_context(.post, '', '')
		app.api_vpm_device_code(mut expired_code_ctx)
		expired := json2.decode[VpmDeviceCodeResponse](expired_code_ctx.res.body)!
		expired_hash := sha256.sum(expired.device_code.bytes()).hex()
		sql app.db {
			update VpmDeviceAuth set expires_at = 1 where device_code_hash == expired_hash
		}!
		mut expired_poll := vpm_test_context(.get, '', '')
		expired_poll.query['device_code'] = expired.device_code
		app.api_vpm_device_token(mut expired_poll)
		assert json2.decode[map[string]string](expired_poll.res.body)!['error'] == 'expired_token'

		mut denied_code_ctx := vpm_test_context(.post, '', '')
		app.api_vpm_device_code(mut denied_code_ctx)
		denied := json2.decode[VpmDeviceCodeResponse](denied_code_ctx.res.body)!
		denied_hash := sha256.sum(denied.device_code.bytes()).hex()
		sql app.db {
			update VpmDeviceAuth set status = 'denied' where device_code_hash == denied_hash
		}!
		mut denied_poll := vpm_test_context(.get, '', '')
		denied_poll.query['device_code'] = denied.device_code
		app.api_vpm_device_token(mut denied_poll)
		assert json2.decode[map[string]string](denied_poll.res.body)!['error'] == 'access_denied'
	} $else {
		assert true
	}
}

fn test_vpm_registry_read_routes_on_gitly() {
	$if sqlite ? {
		root := os.join_path(os.temp_dir(), 'gitly_vpm_read_${os.getpid()}')
		os.rmdir_all(root) or {}
		os.mkdir_all(root)!
		defer {
			os.rmdir_all(root) or {}
		}
		mut app := platform_test_app(root)!
		defer {
			app.db.close() or {}
		}
		insert_platform_user(mut app, 1, 'alice', false)!
		bare := os.join_path(root, 'repos', 'alice', 'demo.git')
		os.mkdir_all(os.dir(bare))!
		assert git.Git.exec(['init', '--bare', bare]).exit_code == 0
		repo := insert_platform_repo(mut app, 1, 1, 'alice', 'demo', bare, true)!
		_, alice_token := app.add_scoped_api_token(1, 'vpm', [api_token_scope_api],
			int(time.now().unix()) + 3600)!
		alice_auth := 'Bearer ${alice_token}'
		repo_url := 'https://gitly.example.test/alice/demo'

		versions := ['1.0.0', '1.2.0', '2.0.0']
		for version in versions {
			body := vpm_test_publish_body('alice.demo', version, 'archive ${version}', repo_url)
			mut pub_ctx := vpm_test_context(.post, alice_auth, body)
			app.api_vpm_publish(mut pub_ctx, 'alice.demo', version)
			assert pub_ctx.res.status_code == 200, pub_ctx.res.body
		}
		yank_body := json2.encode(VpmYankPayload{ repository: repo_url })
		mut yank_ctx := vpm_test_context(.post, alice_auth, yank_body)
		app.api_vpm_yank(mut yank_ctx, 'alice.demo', '2.0.0')
		assert yank_ctx.res.status_code == 200, yank_ctx.res.body
		assert app.list_repo_packages(repo.id).len == 3

		mut config_ctx := vpm_test_context(.get, '', '')
		app.api_vpm_registry_config(mut config_ctx)
		assert config_ctx.res.status_code == 200
		conf := json2.decode[VpmRegistryConfig](config_ctx.res.body)!
		assert conf.dl == 'https://gitly.example.test'
		assert conf.api == 'https://gitly.example.test/api'
		assert !conf.auth_required
		assert conf.public_key == ''
		mut local_ctx := vpm_test_context(.get, '', '')
		local_ctx.req.header.set(.host, 'localhost:8080')
		app.api_vpm_registry_config(mut local_ctx)
		assert json2.decode[VpmRegistryConfig](local_ctx.res.body)!.dl == 'http://localhost:8080'

		mut list_ctx := vpm_test_context(.get, '', '')
		app.api_vpm_registry_module_artifact(mut list_ctx, 'alice.demo', 'list')
		assert list_ctx.res.status_code == 200, list_ctx.res.body
		assert json2.decode[[]string](list_ctx.res.body)! == ['2.0.0', '1.2.0', '1.0.0']

		mut unknown_list := vpm_test_context(.get, '', '')
		app.api_vpm_registry_module_artifact(mut unknown_list, 'nobody.unknown', 'list')
		assert unknown_list.res.status_code == 200
		assert json2.decode[[]string](unknown_list.res.body)!.len == 0

		mut info_ctx := vpm_test_context(.get, '', '')
		app.api_vpm_registry_module_artifact(mut info_ctx, 'alice.demo', '1.2.0.info')
		assert info_ctx.res.status_code == 200, info_ctx.res.body
		info := json2.decode[VpmRegistryModule](info_ctx.res.body)!
		assert info.name == 'alice.demo'
		assert info.version == '1.2.0'
		assert info.checksum == 'sha256:${sha256.sum('archive 1.2.0'.bytes()).hex()}'
		assert info.published_at.contains('T') && info.published_at.ends_with('Z')
		assert info.dependencies.len == 0
		assert info.features.len == 0
		assert !info.yanked

		mut yanked_info := vpm_test_context(.get, '', '')
		app.api_vpm_registry_module_artifact(mut yanked_info, 'alice.demo', '2.0.0.info')
		assert json2.decode[VpmRegistryModule](yanked_info.res.body)!.yanked

		mut zip_ctx := vpm_test_context(.get, '', '')
		app.api_vpm_registry_module_artifact(mut zip_ctx, 'alice.demo', '1.2.0.zip')
		assert zip_ctx.res.status_code == 200
		assert zip_ctx.res.header.get(.content_type) or { '' } == 'application/zip'
		assert zip_ctx.res.body == 'archive 1.2.0'

		mut latest_ctx := vpm_test_context(.get, '', '')
		app.api_vpm_registry_latest(mut latest_ctx, 'alice.demo')
		assert latest_ctx.res.status_code == 200, latest_ctx.res.body
		assert json2.decode[VpmRegistryModule](latest_ctx.res.body)!.version == '1.2.0'

		mut missing_zip := vpm_test_context(.get, '', '')
		app.api_vpm_registry_module_artifact(mut missing_zip, 'alice.demo', '9.9.9.zip')
		assert missing_zip.res.status_code == 404
		assert missing_zip.res.body == vpm_not_found_body

		mut missing_latest := vpm_test_context(.get, '', '')
		app.api_vpm_registry_latest(mut missing_latest, 'nobody.unknown')
		assert missing_latest.res.status_code == 404
		assert missing_latest.res.body == vpm_not_found_body

		mut traversal := vpm_test_context(.get, '', '')
		app.api_vpm_registry_module_artifact(mut traversal, '../etc', 'list')
		assert traversal.res.status_code == 400
		mut traversal_latest := vpm_test_context(.get, '', '')
		app.api_vpm_registry_latest(mut traversal_latest, '..')
		assert traversal_latest.res.status_code == 400
	} $else {
		assert true
	}
}
