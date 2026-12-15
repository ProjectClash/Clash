package ackhandler

func slicesAppendSeq[Slice ~[]E, E any](s Slice, seq func(yield func(E) bool)) Slice {
	seq(func(v E) bool {
		s = append(s, v)
		return true
	})
	return s
}

func slicesCollect[E any](seq func(yield func(E) bool)) []E {
	return slicesAppendSeq([]E(nil), seq)
}
