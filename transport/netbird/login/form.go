package login

import (
	"io"
	"net/url"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const maxFeedbackLength = 200

type form struct {
	action string
	method string
	// values holds what a browser would submit untouched: hidden inputs and the checked choices.
	values url.Values
	// fields holds the names of the inputs a person would fill in.
	fields map[string]bool
}

type page struct {
	title    string
	feedback string
	forms    []form
}

func (p *page) formWith(field string) *form {
	for i := range p.forms {
		if p.forms[i].fields[field] {
			return &p.forms[i]
		}
	}
	return nil
}

func parsePage(reader io.Reader) (*page, error) {
	root, err := html.Parse(reader)
	if err != nil {
		return nil, err
	}
	var result page
	var visit func(node *html.Node, current *form)
	visit = func(node *html.Node, current *form) {
		if node.Type == html.ElementNode {
			switch node.DataAtom {
			case atom.Title:
				if result.title == "" {
					result.title = shorten(textOf(node))
				}
			case atom.Form:
				parsed := form{
					action: attribute(node, "action"),
					method: strings.ToUpper(attribute(node, "method")),
					values: make(url.Values),
					fields: make(map[string]bool),
				}
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					visit(child, &parsed)
				}
				result.forms = append(result.forms, parsed)
				return
			case atom.Input:
				if current != nil {
					current.addInput(node)
				}
			}
			if result.feedback == "" && isFeedback(node) {
				result.feedback = shorten(textOf(node))
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child, current)
		}
	}
	visit(root, nil)
	return &result, nil
}

func (f *form) addInput(node *html.Node) {
	name := attribute(node, "name")
	if name == "" {
		return
	}
	switch strings.ToLower(attribute(node, "type")) {
	case "hidden":
		f.values.Add(name, attribute(node, "value"))
	case "checkbox", "radio":
		if hasAttribute(node, "checked") {
			value := attribute(node, "value")
			if value == "" {
				value = "on"
			}
			f.values.Add(name, value)
		}
	case "submit", "button", "image", "reset", "file":
	default:
		f.fields[name] = true
	}
}

// isFeedback matches the elements in which the Keycloak themes report a rejected form.
func isFeedback(node *html.Node) bool {
	if strings.HasPrefix(attribute(node, "id"), "input-error") {
		return true
	}
	for _, class := range strings.Fields(attribute(node, "class")) {
		if class == "kc-feedback-text" {
			return true
		}
	}
	return false
}

func attribute(node *html.Node, name string) string {
	for _, it := range node.Attr {
		if it.Key == name {
			return it.Val
		}
	}
	return ""
}

func hasAttribute(node *html.Node, name string) bool {
	for _, it := range node.Attr {
		if it.Key == name {
			return true
		}
	}
	return false
}

func textOf(node *html.Node) string {
	var builder strings.Builder
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.TextNode {
			builder.WriteString(node.Data)
			builder.WriteByte(' ')
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(node)
	return builder.String()
}

func shorten(text string) string {
	runes := []rune(strings.Join(strings.Fields(text), " "))
	if len(runes) > maxFeedbackLength {
		runes = append(runes[:maxFeedbackLength], '…')
	}
	return string(runes)
}
