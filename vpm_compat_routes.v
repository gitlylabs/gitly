// Copyright (c) 2019-2026 Alexander Medvednikov. All rights reserved.
// Use of this source code is governed by a GPL license that can be found in the LICENSE file.
module main

// This file exposes the VPM CLI's publish contract on a Gitly instance. It
// delegates storage, immutability, yanking and audit logging to Gitly's own
// package registry (package_type `vpm`), so no parallel package store exists.

import crypto.sha256
import encoding.base64
import json2
import net.urllib
import veb

const vpm_package_type = 'vpm'

struct VpmModuleInfo {
	name     string
	version  string
	checksum string
}

struct VpmPublishPayload {
	info       VpmModuleInfo
	archive    string
	repository string
}

struct VpmYankPayload {
	repository string
}

struct VpmRepoAccessResponse {
	push bool
}

struct VpmMeResponse {
	id       int
	username string
	is_admin bool
}

// vpm_json_error writes a JSON error with an explicit HTTP status.
fn (mut ctx Context) vpm_json_error(code int, message string) veb.Result {
	ctx.res.status_code = code
	ctx.res.status_msg = match code {
		400 { 'Bad Request' }
		401 { 'Unauthorized' }
		403 { 'Forbidden' }
		404 { 'Not Found' }
		409 { 'Conflict' }
		else { 'Internal Server Error' }
	}
	return ctx.json({
		'error': message
	})
}

@['/api/me']
pub fn (mut app App) api_vpm_me(mut ctx Context) veb.Result {
	user := app.api_user_from_ctx(ctx) or { return ctx.vpm_json_error(401, 'authentication required') }
	return ctx.json(VpmMeResponse{
		id:       user.id
		username: user.username
		is_admin: user.is_admin
	})
}

@['/api/repos/:owner/:repo/access']
pub fn (mut app App) api_vpm_repo_access(mut ctx Context, owner string, repo string) veb.Result {
	user := app.api_user_from_ctx(ctx) or { return ctx.vpm_json_error(401, 'authentication required') }
	target := app.find_repo_by_name_and_username(repo, owner) or {
		return ctx.vpm_json_error(404, 'repository not found')
	}
	return ctx.json(VpmRepoAccessResponse{
		push: app.user_can_write_repo(user.id, target)
	})
}

@['/api/modules/:name/@v/:version'; post]
pub fn (mut app App) api_vpm_publish(mut ctx Context, name string, version string) veb.Result {
	user := app.api_user_from_ctx(ctx) or { return ctx.vpm_json_error(401, 'authentication required') }
	payload := json2.decode[VpmPublishPayload](ctx.req.data) or {
		return ctx.vpm_json_error(400, 'invalid publish payload')
	}
	if payload.info.name != name || payload.info.version != version {
		return ctx.vpm_json_error(400, 'payload metadata does not match the request URL')
	}
	if !valid_registry_name(name) || !valid_registry_name(version) {
		return ctx.vpm_json_error(400, 'invalid module name or version')
	}
	archive := base64.decode_strict(payload.archive) or {
		return ctx.vpm_json_error(400, 'invalid base64 archive')
	}
	if archive.len == 0 {
		return ctx.vpm_json_error(400, 'empty archive')
	}
	claimed := payload.info.checksum.trim_string_left('sha256:').trim_string_left('SHA256:')
	if claimed == '' || claimed.to_lower() != sha256.sum(archive).hex() {
		return ctx.vpm_json_error(400, 'archive checksum mismatch')
	}
	repo := vpm_authorize_repo(mut app, user, ctx, payload.repository, name) or {
		return ctx.vpm_json_error(403, err.msg())
	}
	file_name := '${name}-${version}.zip'
	// Identical bytes are an idempotent retry; a different archive for the same
	// version is refused because published versions are immutable.
	if existing := vpm_find_artifact(app, repo.id, name, version) {
		existing_bytes := app.load_platform_blob(existing.blob_id) or {
			return ctx.vpm_json_error(500, 'could not read existing artifact')
		}
		if existing_bytes == archive {
			return ctx.json({
				'ok': true
			})
		}
		return ctx.vpm_json_error(409, 'this version is already published')
	}
	artifact := app.publish_package(repo, user.id, vpm_package_type, name, version, file_name,
		archive, '', '', '') or { return ctx.vpm_json_error(400, err.msg()) }
	app.record_audit_event('project', repo.id, user.id, 'package.publish', 'package',
		artifact.id.str(), '${vpm_package_type}/${name}@${version}', ctx.ip())
	return ctx.json({
		'ok': true
	})
}

@['/api/modules/:name/@v/:version/yank'; post]
pub fn (mut app App) api_vpm_yank(mut ctx Context, name string, version string) veb.Result {
	return vpm_set_yank(mut app, mut ctx, name, version, true)
}

@['/api/modules/:name/@v/:version/unyank'; post]
pub fn (mut app App) api_vpm_unyank(mut ctx Context, name string, version string) veb.Result {
	return vpm_set_yank(mut app, mut ctx, name, version, false)
}

fn vpm_set_yank(mut app App, mut ctx Context, name string, version string, yanked bool) veb.Result {
	user := app.api_user_from_ctx(ctx) or { return ctx.vpm_json_error(401, 'authentication required') }
	payload := json2.decode[VpmYankPayload](ctx.req.data) or {
		return ctx.vpm_json_error(400, 'a repository URL is required')
	}
	repo := vpm_authorize_repo(mut app, user, ctx, payload.repository, name) or {
		return ctx.vpm_json_error(403, err.msg())
	}
	artifact := vpm_find_artifact(app, repo.id, name, version) or {
		return ctx.vpm_json_error(404, 'module version not found')
	}
	app.yank_package(repo.id, artifact.id, yanked) or {
		return ctx.vpm_json_error(500, 'could not update the package')
	}
	action := if yanked { 'package.yank' } else { 'package.unyank' }
	app.record_audit_event('project', repo.id, user.id, action, 'package', artifact.id.str(),
		'${vpm_package_type}/${name}@${version}', ctx.ip())
	return ctx.json({
		'ok': true
	})
}

// vpm_authorize_repo checks that the token's account has write access to the
// repository backing this module and that the module name matches its namespace.
// The repository URL's host must be this Gitly instance, so a token cannot be
// used to claim repositories on a different host.
fn vpm_authorize_repo(mut app App, user User, ctx &Context, repository string, name string) !Repo {
	parsed := urllib.parse(repository) or { return error('a valid repository URL is required') }
	scheme := parsed.scheme.to_lower()
	host := parsed.hostname().to_lower()
	request_host := (ctx.req.header.get(.host) or { '' }).to_lower().trim_left('[').all_before(']').all_before(':')
	if scheme !in ['http', 'https'] || host != request_host {
		return error('repository must belong to this Gitly instance')
	}
	segments := parsed.path.trim_left('/').trim_right('/').trim_string_right('.git').split('/')
	if segments.len != 2 || segments[0] == '' || segments[1] == '' {
		return error('a valid <owner>/<repo> URL is required')
	}
	owner := segments[0]
	repo := app.find_repo_by_name_and_username(segments[1], owner) or {
		return error('repository not found')
	}
	if !app.user_can_write_repo(user.id, repo) {
		return error('you do not have push access to this repository')
	}
	if dot := name.index('.') {
		if name[..dot].to_lower() != owner.to_lower() {
			return error('module name cannot be published under this repository')
		}
	} else if user.username.to_lower() != owner.to_lower() {
		return error('an unprefixed module name must belong to your own account')
	}
	return repo
}

fn vpm_find_artifact(app &App, repo_id int, target_name string, target_version string) ?PackageArtifact {
	rows := sql app.db {
		select from PackageArtifact where repo_id == repo_id && package_type == 'vpm'
			&& name == target_name && version == target_version limit 1
	} or { []PackageArtifact{} }
	if rows.len == 0 {
		return none
	}
	return rows.first()
}
