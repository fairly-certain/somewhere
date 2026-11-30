package machined

func validateStorageFootprint(p PersistentStorage) error {
	if !importIDPattern.MatchString(p.MachineID) || p.Layout != 1 && p.Layout != 2 || len(p.Volumes) < 1 || len(p.Volumes) > maxStagedDataVolumes+1 || p.Layout == 1 && len(p.Volumes) != 1 {
		return ErrPersistentStorage
	}
	ids, guids, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, v := range p.Volumes {
		if !importIDPattern.MatchString(v.ID) || !importIDPattern.MatchString(v.StoreID) || v.StoreID != p.Volumes[0].StoreID || !validDiskGUID(v.GUID) || v.Bytes < 512 || v.Bytes%512 != 0 || v.Bytes > 65536<<30 || ids[v.ID] || guids[v.GUID] {
			return ErrPersistentStorage
		}
		if i == 0 && (v.Role != "root" || v.Key != "") || i > 0 && (v.Role != "data" || !machineNamePattern.MatchString(v.Key) || v.Key == "root" || keys[v.Key]) {
			return ErrPersistentStorage
		}
		ids[v.ID], guids[v.GUID], keys[v.Key] = true, true, true
	}
	return nil
}
