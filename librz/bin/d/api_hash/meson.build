api_hash_sdb_names = [
  'winapi',
]

api_hash_build_dir = meson.current_build_dir()
api_hash_sdb_files = []

foreach file : api_hash_sdb_names
  outfile = '@0@.sdb'.format(file)
  api_hash_sdb_files += custom_target('api_hash_@0@'.format(outfile),
    input: '@0@.sdb.txt'.format(file),
    output: outfile,
    command: sdb_gen_cmd,
    depends: sdb_exe,
    build_by_default: true,
    install: true,
    install_dir: join_paths(rizin_sdb, 'format/api_hash')
  )
endforeach
