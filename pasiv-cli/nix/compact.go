package pasivnix

// Keep the last eight increments for live clients even when a newer base
// covers them. Older manifests have a complete merged image and no base ID.
const maxDeltas = 8

func (c *Catalog) pendingLayers() []Layer {
	if c.BaseGeneration == 0 {
		return nil
	}
	n := c.Generation - c.BaseGeneration
	require(n >= 0 && n <= len(c.Deltas), "incomplete publication history")
	return c.Deltas[len(c.Deltas)-n:]
}

// Called with the publication lock when a new generation must include a
// complete base (first publication, release switch, or ring overflow).
func (s *Store) mergeBase(end int64) {
	s.Merged = s.layer(s.Objects, end)
	s.BaseGeneration = s.Generation + 1
}

func (s *Store) requestCompaction() {
	if len(s.pendingLayers()) >= maxDeltas/2 {
		select {
		case s.compact <- struct{}{}:
		default:
		}
	}
}

func (c Config) compactLayers() {
	for range c.compact {
		safe(func() {
			defer shared(c.State + "/gc.lock")()
			s := openStore(c)
			defer s.f.Close()
			if len(s.pendingLayers()) < maxDeltas/2 {
				return
			}
			var end int64
			require(s.catalog.load("tail", &end), "missing allocation journal")
			through := s.Generation
			layer := s.layer(s.Objects, end)
			check(s.f.Sync())
			s.installBase(through, layer)
		})
	}
}

func (s *Store) installBase(through int, layer Layer) {
	defer lock(s.State + "/publish.lock")()
	s.refresh()
	// Another merge or release may already have covered this snapshot.
	if s.BaseGeneration >= through {
		return
	}
	require(through <= s.Generation && s.Generation-through <= len(s.Deltas), "invalid base generation")
	s.Merged, s.BaseGeneration = layer, through
	// The old manifest is still complete. Advertise the smaller view on the
	// next publication, without overwriting the live slot or changing generation.
	s.commitCatalog(nil, false)
}
