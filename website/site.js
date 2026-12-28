'use strict'

for (const gallery of document.querySelectorAll('[data-gallery]')) {
  const buttons = [...gallery.querySelectorAll('button[data-img]')]
  const image = gallery.querySelector('figure img')
  for (const button of buttons) {
    button.addEventListener('click', () => {
      for (const other of buttons) other.setAttribute('aria-pressed', String(other === button))
      image.alt = button.dataset.alt
      image.src = 'assets/' + button.dataset.img + '.png'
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
