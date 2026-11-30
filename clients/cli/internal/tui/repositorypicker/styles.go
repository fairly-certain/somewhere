package repositorypicker

import (
	"charm.land/bubbles/v2/list"
	"charm.land/lipgloss/v2"
)

func applyNoColor(model *list.Model, delegate *list.DefaultDelegate) {
	plain := func(style lipgloss.Style) lipgloss.Style {
		return style.UnsetForeground().UnsetBackground().UnsetBorderForeground()
	}
	model.Styles.TitleBar = plain(model.Styles.TitleBar)
	model.Styles.Title = plain(model.Styles.Title)
	model.Styles.Spinner = plain(model.Styles.Spinner)
	model.Styles.DefaultFilterCharacterMatch = plain(model.Styles.DefaultFilterCharacterMatch).Underline(true)
	model.Styles.StatusBar = plain(model.Styles.StatusBar)
	model.Styles.StatusEmpty = plain(model.Styles.StatusEmpty)
	model.Styles.StatusBarActiveFilter = plain(model.Styles.StatusBarActiveFilter)
	model.Styles.StatusBarFilterCount = plain(model.Styles.StatusBarFilterCount)
	model.Styles.NoItems = plain(model.Styles.NoItems)
	model.Styles.PaginationStyle = plain(model.Styles.PaginationStyle)
	model.Styles.HelpStyle = plain(model.Styles.HelpStyle)
	model.Styles.ActivePaginationDot = plain(model.Styles.ActivePaginationDot)
	model.Styles.InactivePaginationDot = plain(model.Styles.InactivePaginationDot)
	model.Styles.ArabicPagination = plain(model.Styles.ArabicPagination)
	model.Styles.DividerDot = plain(model.Styles.DividerDot)
	model.Styles.Filter.Focused.Text = plain(model.Styles.Filter.Focused.Text)
	model.Styles.Filter.Focused.Placeholder = plain(model.Styles.Filter.Focused.Placeholder)
	model.Styles.Filter.Focused.Suggestion = plain(model.Styles.Filter.Focused.Suggestion)
	model.Styles.Filter.Focused.Prompt = plain(model.Styles.Filter.Focused.Prompt)
	model.Styles.Filter.Blurred.Text = plain(model.Styles.Filter.Blurred.Text)
	model.Styles.Filter.Blurred.Placeholder = plain(model.Styles.Filter.Blurred.Placeholder)
	model.Styles.Filter.Blurred.Suggestion = plain(model.Styles.Filter.Blurred.Suggestion)
	model.Styles.Filter.Blurred.Prompt = plain(model.Styles.Filter.Blurred.Prompt)
	model.Styles.Filter.Cursor.Color = nil
	model.Help.Styles.Ellipsis = plain(model.Help.Styles.Ellipsis)
	model.Help.Styles.ShortKey = plain(model.Help.Styles.ShortKey)
	model.Help.Styles.ShortDesc = plain(model.Help.Styles.ShortDesc)
	model.Help.Styles.ShortSeparator = plain(model.Help.Styles.ShortSeparator)
	model.Help.Styles.FullKey = plain(model.Help.Styles.FullKey)
	model.Help.Styles.FullDesc = plain(model.Help.Styles.FullDesc)
	model.Help.Styles.FullSeparator = plain(model.Help.Styles.FullSeparator)
	delegate.Styles.NormalTitle = plain(delegate.Styles.NormalTitle)
	delegate.Styles.NormalDesc = plain(delegate.Styles.NormalDesc)
	delegate.Styles.SelectedTitle = plain(delegate.Styles.SelectedTitle).Bold(true)
	delegate.Styles.SelectedDesc = plain(delegate.Styles.SelectedDesc)
	delegate.Styles.DimmedTitle = plain(delegate.Styles.DimmedTitle)
	delegate.Styles.DimmedDesc = plain(delegate.Styles.DimmedDesc)
	delegate.Styles.FilterMatch = plain(delegate.Styles.FilterMatch).Underline(true)
	model.SetDelegate(*delegate)
}
