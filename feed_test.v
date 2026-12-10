module main

import config

fn test_feed_lists_each_reachable_commit_once_across_pages() {
	$if sqlite ? {
		conf := config.Config{
			sqlite: config.SqliteConfig{
				path: ':memory:'
			}
		}
		mut app := App{
			db: connect_db(conf)!
		}
		defer {
			app.db.close() or {}
		}
		app.create_tables()!
		viewer_id := 2
		public_repo := Repo{
			id:        1
			name:      'public-project'
			user_id:   1
			user_name: 'owner'
			is_public: true
		}
		private_repo := Repo{
			...public_repo
			id:        2
			name:      'private-project'
			is_public: false
		}
		for repo in [public_repo, private_repo] {
			app.add_repo(repo)!
			app.watch_repo(repo.id, viewer_id)!
		}
		timestamp := 1_700_000_000
		for i in 0 .. feed_items_per_page + 1 {
			hash := '${i:040x}'
			for branch_id in [1, 2] {
				app.add_commit(public_repo.id, branch_id, hash, 'Author', 1, 'commit ${i}', timestamp)!
			}
		}
		app.add_commit(private_repo.id, 3, 'a'.repeat(40), 'Author', 1, 'private commit', timestamp + 1)!
		unreachable := Commit{
			hash:       'b'.repeat(40)
			created_at: timestamp + 1
			repo_id:    public_repo.id
			message:    'unreachable commit'
		}
		sql app.db {
			insert unreachable into Commit
		}!

		assert app.get_feed_items_count(viewer_id) == feed_items_per_page + 1
		first_page := app.build_user_feed_as_page(viewer_id, 0)
		assert first_page.len == feed_items_per_page
		for index, item in first_page {
			assert item.message.starts_with('commit ${feed_items_per_page - index} (')
		}
		second_page := app.build_user_feed_as_page(viewer_id, feed_items_per_page)
		assert second_page.len == 1
		assert second_page[0].message.starts_with('commit 0 (')
	}
}
