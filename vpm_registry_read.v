// Copyright (c) 2019-2026 Alexander Medvednikov. All rights reserved.
// Use of this source code is governed by a GPL license that can be found in the LICENSE file.
module main

// This file serves the VPM registry read protocol from Gitly's own package
// artifacts (package_type `vpm`). All routes are public and read-only; writes
// remain behind `vpm_compat_routes.v` and the platform registry routes.

import net.urllib
import semver
import time
import veb

const vpm_not_found_body = '{"error": "not found"}'

struct VpmRegistryConfig {
	dl            string
	api           string
	auth_required bool
	public_key    string
}

// VpmRegistryModule matches the CLI's RegistryModule field names and types.
struct VpmRegistryModule {
	name         string
	version      string
	description  string
	license      string
	dependencies map[string]string
	checksum     string
	published_at string
	features     map[string][]string
	yanked       bool
}

fn (mut ctx Context) vpm_registry_not_found() veb.Result {
	ctx.res.status_code = 404
	ctx.res.status_msg = 'Not Found'
	return ctx.text(vpm_not_found_body)
}

// vpm_request_origin derives the public origin from the request's Host header.
// Loopback hosts use http so a local Gitly instance works with `v install`;
// everything else uses https.
fn vpm_request_origin(ctx &Context) !string {
	host := registry_request_host(ctx) or { return error('invalid request host') }
	url := urllib.parse('http://${host}')!
	name := url.hostname().to_lower()
	scheme := if name == 'localhost' || name == '127.0.0.1' || name == '::1'
		|| name.starts_with('127.') || name.ends_with('.localhost') {
		'http'
	} else {
		'https'
	}
	return '${scheme}://${host}'
}

fn vpm_valid_registry_segment(value string) bool {
	return valid_registry_name(value) && !value.contains('/')
}

pub fn (mut app App) api_vpm_registry_config(mut ctx Context) veb.Result {
	origin := vpm_request_origin(ctx) or { return ctx.vpm_json_error(400, 'invalid request host') }
	return ctx.json(VpmRegistryConfig{
		dl:            origin
		api:           '${origin}/api'
		auth_required: false
		public_key:    ''
	})
}

@['/:name/@v/:artifact'; get]
pub fn (mut app App) api_vpm_registry_module_artifact(mut ctx Context, name string,
	artifact string) veb.Result {
	if !vpm_valid_registry_segment(name) {
		return ctx.vpm_json_error(400, 'invalid module name')
	}
	if artifact == 'list' {
		mut versions := []string{}
		mut seen := map[string]bool{}
		for row in vpm_list_registry_artifacts(app, name) {
			if !seen[row.version] {
				seen[row.version] = true
				versions << row.version
			}
		}
		versions.sort_with_compare(vpm_compare_versions_desc)
		return ctx.json(versions)
	}
	if artifact.ends_with('.info') {
		version := artifact[..artifact.len - 5]
		if !vpm_valid_registry_segment(version) {
			return ctx.vpm_json_error(400, 'invalid version')
		}
		rows := vpm_find_registry_artifact(app, name, version)
		if rows.len == 0 {
			return ctx.vpm_registry_not_found()
		}
		return ctx.json(vpm_registry_module_info(app, rows.first()) or {
			return ctx.vpm_registry_not_found()
		})
	}
	if artifact.ends_with('.zip') {
		version := artifact[..artifact.len - 4]
		if !vpm_valid_registry_segment(version) {
			return ctx.vpm_json_error(400, 'invalid version')
		}
		rows := vpm_find_registry_artifact(app, name, version)
		if rows.len == 0 {
			return ctx.vpm_registry_not_found()
		}
		data := app.load_platform_blob(rows.first().blob_id) or {
			return ctx.vpm_registry_not_found()
		}
		ctx.set_header(.content_type, 'application/zip')
		return ctx.text(data.bytestr())
	}
	return ctx.vpm_registry_not_found()
}

@['/:name/@latest'; get]
pub fn (mut app App) api_vpm_registry_latest(mut ctx Context, name string) veb.Result {
	if !vpm_valid_registry_segment(name) {
		return ctx.vpm_json_error(400, 'invalid module name')
	}
	mut rows := vpm_list_registry_artifacts(app, name).filter(!it.yanked)
	if rows.len == 0 {
		return ctx.vpm_registry_not_found()
	}
	rows.sort_with_compare(fn (a &PackageArtifact, b &PackageArtifact) int {
		return vpm_compare_versions_desc(&a.version, &b.version)
	})
	return ctx.json(vpm_registry_module_info(app, rows.first()) or {
		return ctx.vpm_registry_not_found()
	})
}

fn vpm_list_registry_artifacts(app &App, target_name string) []PackageArtifact {
	return sql app.db {
		select from PackageArtifact where package_type == 'vpm' && name == target_name
	} or { []PackageArtifact{} }
}

fn vpm_find_registry_artifact(app &App, target_name string, target_version string) []PackageArtifact {
	return sql app.db {
		select from PackageArtifact where package_type == 'vpm' && name == target_name
			&& version == target_version limit 1
	} or { []PackageArtifact{} }
}

fn vpm_registry_module_info(app &App, artifact PackageArtifact) ?VpmRegistryModule {
	blobs := sql app.db {
		select from PlatformBlob where id == artifact.blob_id limit 1
	} or { []PlatformBlob{} }
	if blobs.len != 1 || blobs.first().oid.len != 64 {
		return none
	}
	return VpmRegistryModule{
		name:         artifact.name
		version:      artifact.version
		description:  ''
		license:      ''
		dependencies: map[string]string{}
		checksum:     'sha256:${blobs.first().oid}'
		published_at: time.unix(artifact.created_at).format_rfc3339()
		features:     map[string][]string{}
		yanked:       artifact.yanked
	}
}

fn vpm_compare_versions_desc(a &string, b &string) int {
	va := semver.from(*a) or { semver.coerce(*a) or { return vpm_compare_plain_desc(*a, *b) } }
	vb := semver.from(*b) or { semver.coerce(*b) or { return vpm_compare_plain_desc(*a, *b) } }
	if va == vb {
		return 0
	}
	return if va < vb { 1 } else { -1 }
}

fn vpm_compare_plain_desc(a string, b string) int {
	return if a > b {
		-1
	} else if a < b {
		1
	} else {
		0
	}
}
