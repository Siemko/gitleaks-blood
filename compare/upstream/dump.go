// Package dump writes down what the tests of gitleaks work with.
package dump

import (
	"encoding/json"
	"os"
	"reflect"
	"sync"
)

var lock sync.Mutex

// Case adds one line: the group, the name, and then names with their values.
func Case(group, name string, rest ...any) {
	line := map[string]any{"group": group, "name": name}
	for i := 0; i+1 < len(rest); i += 2 {
		line[rest[i].(string)] = plain(reflect.ValueOf(rest[i+1]))
	}
	text, err := json.Marshal(line)
	if err != nil {
		panic(err)
	}
	lock.Lock()
	defer lock.Unlock()
	f, err := os.OpenFile(os.Getenv("DUMP"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	_, _ = f.Write(append(text, '\n'))
}

// plain keeps the fields that aren't empty.
func plain(v reflect.Value) any {
	if !v.IsValid() {
		return nil
	}
	if v.CanInterface() && !(v.Kind() == reflect.Pointer && v.IsNil()) {
		switch x := v.Interface().(type) {
		case error:
			return x.Error()
		case interface{ String() string }:
			return x.String()
		}
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return plain(v.Elem())
	case reflect.Struct:
		out := map[string]any{}
		for i := range v.NumField() {
			if field := v.Type().Field(i); field.IsExported() && !v.Field(i).IsZero() {
				out[field.Name] = plain(v.Field(i))
			}
		}
		return out
	case reflect.Slice:
		out := []any{}
		for i := range v.Len() {
			out = append(out, plain(v.Index(i)))
		}
		return out
	case reflect.Map:
		out := map[string]any{}
		for _, k := range v.MapKeys() {
			out[k.String()] = plain(v.MapIndex(k))
		}
		return out
	}
	return v.Interface()
}
