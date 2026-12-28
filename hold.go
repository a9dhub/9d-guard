package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Turning a skill off moves it out of the AI's reach. Nothing is deleted, and
// it can be put back where it was.

type Held struct {
	ID    string    `json:"id"`
	Name  string    `json:"name"`
	Agent string    `json:"agent"`
	From  string    `json:"from"`
	When  time.Time `json:"when"`
}

func heldDir(dir string) string { return filepath.Join(dir, "turned-off") }

func listHeld(dir string) ([]Held, error) {
	out := []Held{}
	b, err := os.ReadFile(filepath.Join(heldDir(dir), "list.json"))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	return out, json.Unmarshal(b, &out)
}

// turnOff accepts only a skill that the inventory lists right now.
func turnOff(p Places, dir, where string) error {
	var s *Skill
	for _, k := range inventory(p).Skills {
		if k.Where == where {
			s = &k
			break
		}
	}
	if s == nil {
		return errors.New("that skill is no longer there")
	}
	return hold(dir, s.Name, s.Agent, s.Where)
}

func hold(dir, name, agent, where string) error {
	list, err := listHeld(dir)
	if err != nil {
		return err
	}
	id, err := newID()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(heldDir(dir), 0o700); err != nil {
		return err
	}
	// The note is written first, so a skill can never be lost track of.
	if err := saveJSON(filepath.Join(heldDir(dir), "list.json"), append(list, Held{id, name, agent, where, time.Now()})); err != nil {
		return err
	}
	if err := os.Rename(where, filepath.Join(heldDir(dir), id)); err != nil {
		saveJSON(filepath.Join(heldDir(dir), "list.json"), list)
		return errors.New("it could not be moved, so it is still on")
	}
	return nil
}

func turnOn(dir, id string) error {
	list, err := listHeld(dir)
	if err != nil {
		return err
	}
	for i, h := range list {
		if h.ID != id {
			continue
		}
		if _, err := os.Lstat(h.From); err == nil {
			return errors.New("something else is now in its place: " + h.From)
		}
		if err := os.MkdirAll(filepath.Dir(h.From), 0o700); err != nil {
			return err
		}
		if err := os.Rename(filepath.Join(heldDir(dir), h.ID), h.From); err != nil {
			return errors.New("it could not be put back")
		}
		return saveJSON(filepath.Join(heldDir(dir), "list.json"), append(append([]Held{}, list[:i]...), list[i+1:]...))
	}
	return errors.New("that skill is not in the list")
}
