// Copyright (C) 2026  mieru authors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package common

import (
	"sync/atomic"
	"time"
)

type Clock struct {
	now atomic.Pointer[time.Time]
}

func (c *Clock) Now() time.Time {
	if now := c.now.Load(); now != nil {
		return *now
	}
	return time.Now()
}

func (c *Clock) SetTime(now time.Time) {
	c.now.Store(&now)
}

func (c *Clock) Advance(d time.Duration) {
	for {
		now := c.now.Load()
		if now == nil {
			panic("Can't advance a real clock. Call SetTime() first.")
		}
		next := now.Add(d)
		if c.now.CompareAndSwap(now, &next) {
			return
		}
	}
}

func (c *Clock) Reset() {
	c.now.Store(nil)
}
