package foxauth

// Bridges for the external test package; compiled only in tests.

func (a *Auth) Config() Config { return a.cfg }

var (
	NewID      = newID
	NewSecret  = newSecret
	HashSecret = hashSecret
)

var FragmentLink = fragmentLink

var (
	NormalizeUsername = normalizeUsername
	NormalizeEmail    = normalizeEmail
	CheckPolicy       = checkPolicy
	HashPassword      = hashPassword
	VerifyPassword    = verifyPassword
)
