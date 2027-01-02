sdb_types_files = [
  'cc-arm-16',
  'cc-arm-32',
  'cc-arm-64',
  'cc-avr-8',
  'cc-c166-16',
  'cc-h8300-16',
  'cc-hexagon-32',
  'cc-hppa-32',
  'cc-m68k-32',
  'cc-mips-32',
  'cc-mips-64',
  'cc-msp430-16',
  'cc-ppc-32',
  'cc-ppc-64',
  'cc-riscv-32',
  'cc-riscv-64',
  'cc-rx-32',
  'cc-sh-32',
  'cc-sparc-32',
  'cc-sparc-64',
  'cc-spc700-16',
  'cc-sysz-64',
  'cc-tms320-16',
  'cc-tms320-32',
  'cc-tricore-32',
  'cc-v810-32',
  'cc-v850-32',
  'cc-x86-16',
  'cc-x86-32',
  'cc-x86-64',
  'cc-xap2-16',
  'cc-xtensa-32',
  'spec',
  'types-16',
  'types-32',
  'types-64',
  'types-arm-ios-16',
  'types-arm-ios-32',
  'types-arm-ios-64',
  'types-android',
  'types-atomic',
  'types-golang-32',
  'types-golang-64',
  'types-golang-pre124-32',
  'types-golang-pre124-64',
  'types-golang-124-32',
  'types-golang-124-64',
  'types-golang-127-32',
  'types-golang-127-64',
  'types-libc',
  'types-linux',
  'types-macos',
  'types-windows',
  'types-x86-macos-64',
  'types-x86-windows-32',
  'types-x86-windows-64',
  'functions-android',
  'functions-libc',
  'functions-linux',
  'functions-macos',
  'functions-windows'
]

win_types_extra = [
  'bcrypt',
  'cfgmgr32',
  'combaseapi',
  'commctrl',
  'consoleapi2',
  'dbghelp',
  'evntrace',
  'fileapi',
  'libloaderapi',
  'memoryapi',
  'ncrypt',
  'objbase',
  'oleauto',
  'processthreadsapi',
  'psapi',
  'securitybaseapi',
  'shellapi',
  'shlwapi',
  'synchapi',
  'sysinfoapi',
  'threadpoolapiset',
  'userenv',
  'winbase',
  'wincred',
  'wincrypt',
  'winhttp',
  'winldap',
  'winnls',
  'winreg',
  'winsock2',
  'winsvc',
  'winuser',
  'ws2spi',
]

fs = import('fs')
types_build_dir = meson.current_build_dir()
types_files = []

foreach file : sdb_types_files
  outfile = '@0@.sdb'.format(file)
  infiles = ['@0@.sdb.txt'.format(file)]
  if file == 'types-windows'
    foreach f : win_types_extra
      win_file = 'types-windows_@0@.sdb.txt'.format(f)
      if fs.exists(win_file)
          infiles += win_file
      endif
    endforeach
  endif
  if file == 'functions-windows'
    foreach f : win_types_extra
      infiles += 'functions-windows_@0@.sdb.txt'.format(f)
    endforeach
  endif
  types_files += [custom_target(outfile,
    input: infiles,
    output: outfile,
    command: sdb_gen_cmd,
    depends: sdb_exe,
    build_by_default: true,
    install: true,
    install_dir: join_paths(rizin_sdb, 'types')
  )]
endforeach
