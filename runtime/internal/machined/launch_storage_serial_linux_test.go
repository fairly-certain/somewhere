package machined

import "testing"

// Independent vectors for the pinned upstream metadata contract, including
// its collision after 20 bytes. A serial is not a unique persistent volume ID.
func TestFirecracker117BackingNodeSerialContract(t *testing.T) {
	t.Parallel()
	for _, item := range []struct {
		device, rdev, inode uint64
		serial              string
	}{
		{37, 58880, 1001, "37588801001"},
		{37, 58896, 1002, "37588961002"},
		{18446744073709551615, 1, 2, "18446744073709551615"},
		{18446744073709551615, 3, 4, "18446744073709551615"},
	} {
		if got := firecrackerBlockSerial(item.device, item.rdev, item.inode); got != item.serial {
			t.Fatal("guest serial differs from pinned upstream contract", got, item)
		}
	}
}
