package opensslrules

// ConfigVariable is the environment variable that names a configuration file, and
// what its value is kept under when a program's settings are read.
const ConfigVariable = "OPENSSL_CONF"

// IncludeVariable is the one that says where the files are that a configuration includes by
// a short name. It is in RunningConfig.NamedBy for a program that reads OpenSSL's usual file.
const IncludeVariable = "OPENSSL_CONF_INCLUDE"
