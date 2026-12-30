'use strict'

for (const gallery of document.querySelectorAll('[data-gallery]')) {
  const buttons = [...gallery.querySelectorAll('button[data-img]')]
  const image = gallery.querySelector('figure img')
  const categories = [...gallery.querySelectorAll('button[data-category]')]
  const panels = [...gallery.querySelectorAll('.view-options')]
  const last = new Map()
  function select(button) {
    for (const other of buttons) other.setAttribute('aria-pressed', String(other === button))
    last.set(button.parentElement, button)
    image.alt = button.dataset.alt
    image.src = 'assets/' + button.dataset.img + '.png'
  }
  for (const button of buttons) button.addEventListener('click', () => select(button))
  for (const category of categories) {
    category.addEventListener('click', () => {
      const view = gallery.querySelector('#' + category.getAttribute('aria-controls'))
      for (const other of categories) other.setAttribute('aria-pressed', String(other === category))
      for (const panel of panels) panel.hidden = panel !== view
      select(last.get(view) || view.querySelector('button[data-img]'))
    })
  }
}

const links = [...document.querySelectorAll('aside nav a[href^="#"]')]
if (links.length) {
  const sections = links.map(link => document.getElementById(link.hash.slice(1)))
  function highlight() {
    let current = 0
    sections.forEach((section, i) => {
      if (section.getBoundingClientRect().top <= 145) current = i
    })
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 8) {
      current = sections.length - 1
    }
    links.forEach((link, i) => {
      link.classList.toggle('active', i === current)
      if (i === current) link.setAttribute('aria-current', 'location')
      else link.removeAttribute('aria-current')
    })
  }
  window.addEventListener('scroll', highlight, {passive:true})
  highlight()
}
