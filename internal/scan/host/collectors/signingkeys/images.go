package signingkeys

// Podman, Skopeo and Buildah decide from one file, policy.json, which container images to
// accept: any, none, or those signed with a key that the file names. The first of these is
// used, and the others are not read:
//
//   - the user's own, ~/.config/containers/policy.json;
//   - the administrator's, /etc/containers/policy.json;
//   - the distribution's, /usr/share/containers/policy.json.
//
// Seen with Podman 6.1.4 on AlmaLinux 10 (2027-01-01) and in its source (container-libs,
// storage/pkg/configfile). FreeBSD has the last two under /usr/local. Two things can name
// another file, and are not followed: the variables CONTAINERS_POLICY_JSON and
// XDG_CONFIG_HOME, and a program's own option or settings (CRI-O's signature_policy).
//
// The format is in containers-policy.json(5).

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/hordwise/hordwise/internal/data/certinfo"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
	"github.com/hordwise/hordwise/internal/data/report/signingreport"
	"github.com/hordwise/hordwise/internal/scan/host/regularfile"
)

// imagePolicyFile is a policy.json that is in force, and whose it is.
type imagePolicyFile struct {
	path string
	user string // empty for the machine's
}

// imagePolicyFiles finds the policies in force: the machine's, then each user's own.
func imagePolicyFiles(root, system string) []imagePolicyFile {
	places := []string{"/etc/containers/policy.json", "/usr/share/containers/policy.json"}
	if system == "freebsd" {
		places = []string{"/usr/local/etc/containers/policy.json", "/usr/local/share/containers/policy.json"}
	}
	files := []imagePolicyFile{}
	for _, place := range places {
		if exists(filepath.Join(root, place)) {
			files = append(files, imagePolicyFile{path: place})
			break
		}
	}
	for _, home := range homeFolders(root) {
		if place := home + "/.config/containers/policy.json"; exists(filepath.Join(root, place)) {
			files = append(files, imagePolicyFile{path: place, user: filepath.Base(home)})
		}
	}
	return files
}

// ReadImageSigning reads the policies for container images and the keys that they name. It
// gives nil if the machine has no such policy.
func ReadImageSigning(root, system string, now time.Time) *signingreport.ImageSigning {
	files := imagePolicyFiles(root, system)
	if len(files) == 0 {
		return nil
	}
	found := &signingreport.ImageSigning{Policies: []signingreport.ImagePolicy{}, Keys: []signingreport.ImageKey{}}
	keys := imageKeys{root: root, now: now, read: map[imageKeyPlace][]signingreport.ImageKey{}, at: map[string]int{}}
	for _, file := range files {
		policy := signingreport.ImagePolicy{File: file.path, User: file.user, UnsignedRegistries: []string{}, RefusedRegistries: []string{}}
		data, err := regularfile.Read(filepath.Join(root, file.path))
		var scopes []imageScope
		if err == nil {
			scopes, err = parseImagePolicy(data)
		}
		if err != nil {
			policy.NotRead = err.Error()
			found.Policies = append(found.Policies, policy)
			continue
		}
		for _, scope := range scopes {
			outcome := scope.outcome()
			switch {
			case scope.decidesOthers:
				policy.OtherRegistries = outcome
			case scope.registry && outcome == signingreport.ImagesUnsigned:
				policy.UnsignedRegistries = append(policy.UnsignedRegistries, scope.name)
			case scope.registry && outcome == signingreport.ImagesRefused:
				policy.RefusedRegistries = append(policy.RefusedRegistries, scope.name)
			}
			if outcome == signingreport.ImagesSigned {
				for _, requirement := range scope.requirements {
					keys.add(requirement, file, scope.name)
				}
			}
		}
		found.Policies = append(found.Policies, policy)
	}
	found.Keys = append(found.Keys, keys.found...)
	return found
}

// imageScope is a part of a policy: which images it is for, and what it asks of them.
type imageScope struct {
	name string
	// registry is set for a registry, or a part of one, that the policy names. Images can also
	// come from a folder or an archive.
	registry bool
	// decidesOthers is set for the part that counts for the registries not named.
	decidesOthers bool
	requirements  []imageRequirement
}

// imageRequirement is one thing asked of an image. Names are those of the file.
type imageRequirement struct {
	Type string `json:"type"`
	// The keys: OpenPGP ones for "signedBy", Sigstore's for "sigstoreSigned". encoding/json
	// undoes the base64 of a []byte.
	KeyPath  string   `json:"keyPath"`
	KeyPaths []string `json:"keyPaths"`
	KeyData  []byte   `json:"keyData"`
	KeyDatas [][]byte `json:"keyDatas"`

	Fulcio *struct {
		CAPath string `json:"caPath"`
		CAData []byte `json:"caData"`
	} `json:"fulcio"`
	PKI *struct {
		RootsPath         string `json:"caRootsPath"`
		RootsData         []byte `json:"caRootsData"`
		IntermediatesPath string `json:"caIntermediatesPath"`
		IntermediatesData []byte `json:"caIntermediatesData"`
	} `json:"pki"`

	RekorPath  string   `json:"rekorPublicKeyPath"`
	RekorPaths []string `json:"rekorPublicKeyPaths"`
	RekorData  []byte   `json:"rekorPublicKeyData"`
	RekorDatas [][]byte `json:"rekorPublicKeyDatas"`
}

// The kinds of requirement.
const (
	requireNothing  = "insecureAcceptAnything"
	requireNever    = "reject"
	requireOpenPGP  = "signedBy"
	requireSigstore = "sigstoreSigned"
)

// parseImagePolicy reads a policy.json into its parts, in a fixed order: the registries by
// name, what counts for the other registries, then images that do not come from one. Podman
// refuses a file with a requirement it does not know, and then every image, which is why one
// is an error here too.
func parseImagePolicy(data []byte) ([]imageScope, error) {
	var file struct {
		Default    []imageRequirement                       `json:"default"`
		Transports map[string]map[string][]imageRequirement `json:"transports"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	scopes := []imageScope{}
	registries := file.Transports["docker"] // the name for every registry, Docker's or not
	for _, name := range slices.Sorted(maps.Keys(registries)) {
		if name != "" {
			scopes = append(scopes, imageScope{name: name, registry: true, requirements: registries[name]})
		}
	}
	others, named := registries[""]
	if named {
		scopes = append(scopes, imageScope{name: signingreport.OtherRegistries, decidesOthers: true, requirements: others})
	}
	for _, transport := range slices.Sorted(maps.Keys(file.Transports)) {
		if transport == "docker" {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(file.Transports[transport])) {
			scopes = append(scopes, imageScope{name: transport + ":" + name, requirements: file.Transports[transport][name]})
		}
	}
	if named {
		scopes = append(scopes, imageScope{name: "images from elsewhere", requirements: file.Default})
	} else {
		scopes = append(scopes, imageScope{name: signingreport.OtherRegistries, decidesOthers: true, requirements: file.Default})
	}

	for _, scope := range scopes {
		if len(scope.requirements) == 0 {
			return nil, fmt.Errorf("it has no requirements for %s", scope.name)
		}
		for _, requirement := range scope.requirements {
			if !slices.Contains([]string{requireNothing, requireNever, requireOpenPGP, requireSigstore}, requirement.Type) {
				return nil, fmt.Errorf("it has a kind of requirement that is not known here: %q", requirement.Type)
			}
		}
	}
	return scopes, nil
}

// outcome is what happens to an image: it must meet every requirement.
func (s imageScope) outcome() string {
	outcome := signingreport.ImagesUnsigned
	for _, requirement := range s.requirements {
		switch requirement.Type {
		case requireNever:
			return signingreport.ImagesRefused
		case requireOpenPGP, requireSigstore:
			outcome = signingreport.ImagesSigned
		}
	}
	return outcome
}

// imageKeyPlace is a file, or data written in a policy, with one kind of key.
type imageKeyPlace struct {
	path   string
	inline string
	use    string
	// openPGP is set for a keyring, which UseImages alone does not tell from a Sigstore key.
	openPGP bool
}

// imageKeys gathers the keys of every policy, each key once with every place it is named.
type imageKeys struct {
	root  string
	now   time.Time
	read  map[imageKeyPlace][]signingreport.ImageKey // many registries can name one file
	found []signingreport.ImageKey
	at    map[string]int // a key's place in found
}

// add adds the keys of a requirement.
func (k *imageKeys) add(r imageRequirement, policy imagePolicyFile, registry string) {
	from := func(use string, openPGP bool, paths []string, data ...[]byte) {
		for _, path := range paths {
			if path != "" {
				k.addPlace(imageKeyPlace{path: path, use: use, openPGP: openPGP}, policy, registry)
			}
		}
		for _, inline := range data {
			if len(inline) > 0 {
				k.addPlace(imageKeyPlace{inline: string(inline), use: use, openPGP: openPGP}, policy, registry)
			}
		}
	}
	from(signingreport.UseImages, r.Type == requireOpenPGP, append([]string{r.KeyPath}, r.KeyPaths...), append([][]byte{r.KeyData}, r.KeyDatas...)...)
	if r.Type != requireSigstore {
		return
	}
	if r.Fulcio != nil {
		from(signingreport.UseFulcio, false, []string{r.Fulcio.CAPath}, r.Fulcio.CAData)
	}
	if r.PKI != nil {
		from(signingreport.UseAuthority, false, []string{r.PKI.RootsPath, r.PKI.IntermediatesPath}, r.PKI.RootsData, r.PKI.IntermediatesData)
	}
	from(signingreport.UseLog, false, append([]string{r.RekorPath}, r.RekorPaths...), append([][]byte{r.RekorData}, r.RekorDatas...)...)
}

// addPlace adds the keys of a file, or of data in the policy itself.
func (k *imageKeys) addPlace(place imageKeyPlace, policy imagePolicyFile, registry string) {
	keys, seen := k.read[place]
	if !seen {
		keys = readImageKeys(k.root, place, k.now)
		k.read[place] = keys
	}
	file := place.path
	if file == "" {
		file = "key written in " + policy.path
	}
	for _, key := range keys {
		id := key.Use + " " + key.Fingerprint
		if key.Fingerprint == "" {
			id = key.Use + " file " + file
		}
		at, known := k.at[id]
		if !known {
			at = len(k.found)
			k.at[id] = at
			k.found = append(k.found, key)
		}
		sources := &k.found[at].TrustedBy
		same := slices.IndexFunc(*sources, func(s signingreport.ImageKeySource) bool {
			return s.File == file && s.Policy == policy.path
		})
		if same < 0 {
			same = len(*sources)
			*sources = append(*sources, signingreport.ImageKeySource{File: file, Policy: policy.path, User: policy.user})
		}
		(*sources)[same].Registries = appendNew((*sources)[same].Registries, registry)
	}
}

// readImageKeys reads the keys in one place. What cannot be read is a key that says why.
func readImageKeys(root string, place imageKeyPlace, now time.Time) []signingreport.ImageKey {
	problem := func(why string) []signingreport.ImageKey {
		return []signingreport.ImageKey{{Use: place.use, NotRead: why}}
	}
	data := []byte(place.inline)
	if place.path != "" {
		if !strings.HasPrefix(place.path, "/") {
			return problem("not read, as its path depends on the folder that the program is started in")
		}
		var err error
		if data, err = regularfile.Read(filepath.Join(root, place.path)); errors.Is(err, os.ErrNotExist) {
			return problem("images that need it are refused, as the file is missing")
		} else if err != nil {
			return problem("could not be read: " + err.Error())
		}
	}
	var keys []signingreport.ImageKey
	var err error
	switch {
	case place.openPGP:
		keys, err = openPGPImageKeys(data, now)
	case place.use == signingreport.UseFulcio || place.use == signingreport.UseAuthority:
		keys, err = authorityKeys(data, place.use, now)
	default:
		keys, err = sigstoreKey(data, place.use)
	}
	if err != nil {
		keys = append(keys, problem("could not be read: "+err.Error())...)
	}
	return keys
}

// openPGPImageKeys reads a keyring.
func openPGPImageKeys(data []byte, now time.Time) ([]signingreport.ImageKey, error) {
	found, err := ReadKeyring(data)
	keys := []signingreport.ImageKey{}
	for _, k := range found {
		keys = append(keys, signingreport.ImageKey{
			Use: signingreport.UseImages, Algorithm: k.Algorithm, Bits: scalar.Bits(k.Bits), Curve: k.Curve,
			Fingerprint: k.Fingerprint, Name: k.UserID, Subkey: k.Subkey, Expires: k.Expires, Revoked: k.Revoked,
			Expired: !k.Expires.IsZero() && now.After(k.Expires),
		})
	}
	return keys, err
}

// sigstoreKey reads a Sigstore key: the first PEM block of a file, which can have words before
// it, as Red Hat's has.
func sigstoreKey(data []byte, use string) ([]signingreport.ImageKey, error) {
	block, _ := pem.Decode(data)
	if block != nil && block.Type == "RSA PUBLIC KEY" { // the older form, which Podman reads too
		public, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		if block.Bytes, err = x509.MarshalPKIXPublicKey(public); err != nil {
			return nil, err
		}
		data = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: block.Bytes})
	}
	algorithm, bits, curve, err := ReadPEMPublicKey(data)
	if err != nil {
		return nil, err
	}
	return []signingreport.ImageKey{{Use: use, Algorithm: algorithm, Bits: scalar.Bits(bits), Curve: curve,
		Fingerprint: fingerprintOf(block.Bytes)}}, nil
}

// authorityKeys reads the certificates of an authority. Podman passes over what it cannot read
// in such a file, unless there is nothing else.
func authorityKeys(data []byte, use string, now time.Time) ([]signingreport.ImageKey, error) {
	keys := []signingreport.ImageKey{}
	for rest := bytes.TrimSpace(data); len(rest) > 0; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if block.Type != "CERTIFICATE" || err != nil {
			continue
		}
		key := certinfo.DescribePublicKey(certificate)
		keys = append(keys, signingreport.ImageKey{
			Use: use, Algorithm: key.Algorithm, Bits: key.Bits, Curve: key.Curve,
			Fingerprint: fingerprintOf(certificate.Raw), Name: certinfo.DistinguishedName(certificate.Subject),
			Expires: certificate.NotAfter,
			// Fulcio's certificates are checked as of the time in the log of signatures, and
			// others as of now.
			Expired: use == signingreport.UseAuthority && now.After(certificate.NotAfter),
			Certificate: &signingreport.ImageAuthority{
				Issuer: certinfo.DistinguishedName(certificate.Issuer), NotBefore: certificate.NotBefore,
				SerialNumber: certificate.SerialNumber.Text(16), SignatureAlgorithm: certinfo.SignatureAlgorithmName(certificate),
			},
		})
	}
	if len(keys) == 0 {
		return nil, errors.New("no certificate in it")
	}
	return keys, nil
}

// fingerprintOf is the SHA-256 of a key or certificate, in hexadecimal.
func fingerprintOf(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}
