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
