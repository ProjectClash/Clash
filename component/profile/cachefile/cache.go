package cachefile

import (
	syncatomic "sync/atomic"

	"errors"
	"os"
	"sync"
	"time"

	"github.com/ProjectClash/Clash/component/profile"
	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/log"

	"github.com/metacubex/bbolt"
)

var (
	initMu      sync.Mutex
	initialized bool
	disabled    bool
	released    bool
	cachePath   string
	openedPath  string
	fileMode    os.FileMode = 0o666
	defaultCache syncatomic.Pointer[CacheFile]
	beforeRelease []func(*CacheFile)

	bucketSelected = []byte("selected")
	bucketSelectedByProfile = []byte("selected-by-profile")
	bucketFakeip            = []byte("fakeip")
	bucketFakeip6           = []byte("fakeip6")
	bucketETag              = []byte("etag")
	bucketSubscriptionInfo  = []byte("subscriptioninfo")
	bucketStorage           = []byte("storage")
)

// CacheFile store and update the cache file
type CacheFile struct {
	DB *bbolt.DB
}

var selectedObserver syncatomic.Pointer[func(group, selected string)]

func SetSelectedObserver(observe func(group, selected string)) {
	if observe == nil {
		selectedObserver.Store(nil)
		return
	}
	selectedObserver.Store(&observe)
}

var selectedScope syncatomic.Pointer[string]

func SetSelectedScope(scope string) {
	if scope == "" {
		selectedScope.Store(nil)
		return
	}
	selectedScope.Store(&scope)
}

var selectionPublication sync.Mutex

var ErrGroupReplaced = errors.New("the group was replaced by a change of configuration")

func PublishSelections(scope string, publish func()) {
	selectionPublication.Lock()
	defer selectionPublication.Unlock()
	SetSelectedScope(scope)
	publish()
}

func (c *CacheFile) Select(group, selected string, live func() bool, change func() error) error {
	selectionPublication.Lock()
	defer selectionPublication.Unlock()
	if !live() {
		return ErrGroupReplaced
	}
	if err := change(); err != nil {
		return err
	}
	c.SetSelected(group, selected)
	return nil
}

func selectedBucket(t *bbolt.Tx, scope *string, create bool) (*bbolt.Bucket, error) {
	if scope == nil {
		if create {
			return t.CreateBucketIfNotExists(bucketSelected)
		}
		return t.Bucket(bucketSelected), nil
	}
	if create {
		parent, err := t.CreateBucketIfNotExists(bucketSelectedByProfile)
		if err != nil {
			return nil, err
		}
		return parent.CreateBucketIfNotExists([]byte(*scope))
	}
	parent := t.Bucket(bucketSelectedByProfile)
	if parent == nil {
		return nil, nil
	}
	return parent.Bucket([]byte(*scope)), nil
}

func (c *CacheFile) SetSelected(group, selected string) {
	if observe := selectedObserver.Load(); observe != nil {
		(*observe)(group, selected)
	}
	if !profile.StoreSelected.Load() {
		return
	} else if c.DB == nil {
		return
	}

	scope := selectedScope.Load()
	err := c.DB.Batch(func(t *bbolt.Tx) error {
		bucket, err := selectedBucket(t, scope, true)
		if err != nil {
			return err
		}
		return bucket.Put([]byte(group), []byte(selected))
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
		return
	}
}

func (c *CacheFile) SelectedMap() map[string]string {
	if !profile.StoreSelected.Load() {
		return nil
	} else if c.DB == nil {
		return nil
	}

	mapping := map[string]string{}
	scope := selectedScope.Load()
	c.DB.View(func(t *bbolt.Tx) error {
		bucket, _ := selectedBucket(t, scope, false)
		if bucket == nil {
			return nil
		}

		c := bucket.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			mapping[string(k)] = string(v)
		}
		return nil
	})
	return mapping
}

func (c *CacheFile) Close() error {
	if c == nil || c.DB == nil {
		return nil
	}
	return c.DB.Close()
}

func DisablePersistentCache() error {
	initMu.Lock()
	defer initMu.Unlock()
	if initialized {
		if disabled {
			return nil
		}
		return errors.New("cachefile: cache already initialized")
	}
	disabled = true
	return nil
}

func SetPersistentCachePath(path string) error {
	initMu.Lock()
	defer initMu.Unlock()
	if initialized {
		if path == openedPath {
			return nil
		}
		return errors.New("cachefile: cache already initialized")
	}
	cachePath = path
	return nil
}

func openLocked() *CacheFile {
	initialized = true
	path := cachePath
	if path == "" {
		path = C.Path.Cache()
	}
	openedPath = path
	if disabled {
		return &CacheFile{}
	}
	options := bbolt.Options{Timeout: time.Second, NoStatistics: true}
	db, err := bbolt.Open(path, fileMode, &options)
	switch err {
	case bbolt.ErrInvalid, bbolt.ErrChecksum, bbolt.ErrVersionMismatch:
		if err = os.Remove(path); err != nil {
			log.Warnln("[CacheFile] remove invalid cache file error: %s", err.Error())
			break
		}
		log.Infoln("[CacheFile] remove invalid cache file and create new one")
		db, err = bbolt.Open(path, fileMode, &options)
	}
	if err != nil {
		log.Warnln("[CacheFile] can't open cache file: %s", err.Error())
	}
	return &CacheFile{DB: db}
}

// Cache return singleton of CacheFile
func Cache() *CacheFile {
	if cache := defaultCache.Load(); cache != nil {
		return cache
	}
	initMu.Lock()
	defer initMu.Unlock()
	if cache := defaultCache.Load(); cache != nil {
		return cache
	}
	cache := openLocked()
	defaultCache.Store(cache)
	return cache
}

func Release() error {
	initMu.Lock()
	defer initMu.Unlock()
	if disabled {
		return nil
	}
	released = true
	previous := defaultCache.Swap(&CacheFile{})
	if previous == nil || previous.DB == nil {
		return nil
	}
	for _, prepare := range beforeRelease {
		prepare(previous)
	}
	return previous.DB.Close()
}

func OnRelease(prepare func(*CacheFile)) {
	initMu.Lock()
	defer initMu.Unlock()
	beforeRelease = append(beforeRelease, prepare)
}

func Reopen() {
	initMu.Lock()
	defer initMu.Unlock()
	if !released {
		return
	}
	released = false
	defaultCache.Store(nil)
}
